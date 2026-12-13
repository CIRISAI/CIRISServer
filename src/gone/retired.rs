//! 0.6 rev 9: items persist 62.0.0 (2da3d938) DELETED from its earlier rule
//! layer that legacy server modules still name. Persist has no replacement
//! for them over the earlier JSON attestation rows (its v62 reads of those
//! tables answer nothing). What is here, each named in
//! FSD/SERVER_0_6_REV9_PERSIST62.md:
//!
//! - PURE items copied verbatim from persist d5c98b11 (constants, the
//!   `CommittedKey` commitment, the CEG §6.1 precedence order, the key
//!   statement fold): no rule over held rows is decided here that persist
//!   did not decide the same way before;
//! - `retired_ids`: the producer-retraction arm only (persist's door stamps,
//!   arms 2-4, are gone with the door that wrote them);
//! - `trusted_roots_of`: answers `Unsupported`, as persist answers every
//!   retired read (ADOPTION_62 "Retired: these return Unsupported").

#![allow(dead_code)]

use ciris_persist::federation::types::{attestation_type, Attestation, Revocation};
use ciris_persist::federation::Error;

/// `federation::trust_root` (d5c98b11).
pub mod trust_root {
    use super::Error;

    /// The accord's liveness dimension.
    pub const ACCORD_HEARTBEAT_DIMENSION: &str = "accord:lifecycle:v1";
    /// The trust charter dimension.
    pub const TRUST_CHARTER_DIMENSION: &str = "trust:charter:v1";
    /// The trust conferral dimension.
    pub const TRUST_CONFERS_DIMENSION: &str = "trust:confers:v1";
    /// The trust acceptance dimension.
    pub const TRUST_ACCEPTS_DIMENSION: &str = "trust:accepts:v1";
    /// `infra:attest`.
    pub const INFRA_ATTEST_SCOPE: &str = "infra:attest";
    /// `infra:serve`.
    pub const INFRA_SERVE_SCOPE: &str = "infra:serve";
    /// The charter's pre-rotation member.
    pub const CHARTER_PRE_ROTATION_FIELD: &str =
        ciris_persist::federation::envelope::paths::PRE_ROTATION_COMMITMENT;

    /// One element of a key commitment (CC 3.2 T3).
    #[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
    pub struct CommittedKey {
        /// The key's id.
        pub key_id: String,
        /// The Ed25519 public key, standard base64.
        pub pubkey_ed25519_base64: String,
        /// The ML-DSA-65 public key, standard base64.
        pub pubkey_ml_dsa_65_base64: String,
    }

    /// `lowercase_hex(sha256(JCS(elements sorted by key_id))))` (d5c98b11).
    ///
    /// # Errors
    /// An empty set, a repeated key id, or a canonicalization failure.
    pub fn pre_rotation_commitment(keys: &[CommittedKey]) -> Result<String, Error> {
        use sha2::Digest as _;
        if keys.is_empty() {
            return Err(Error::InvalidArgument("a key commitment needs at least one key".into()));
        }
        let mut sorted: Vec<&CommittedKey> = keys.iter().collect();
        sorted.sort_unstable_by(|a, b| a.key_id.cmp(&b.key_id));
        if sorted.windows(2).any(|w| w[0].key_id == w[1].key_id) {
            return Err(Error::InvalidArgument(
                "a key commitment names each key once; a key id repeats".into(),
            ));
        }
        let value = serde_json::to_value(&sorted)
            .map_err(|e| Error::InvalidArgument(format!("committed keys serialize: {e}")))?;
        let canonical = ciris_persist::verify::canonical::ceg_produce_canonicalize(&value)
            .map_err(|e| Error::InvalidArgument(format!("committed keys canonicalize: {e}")))?;
        Ok(hex::encode(sha2::Sha256::digest(&canonical)))
    }

    /// The roots a node accepts, over the earlier attestation rows. Persist
    /// 62.0 deleted this walk with no replacement; the read is retired.
    ///
    /// # Errors
    /// Always `Unsupported` (`trusted_roots_of`).
    pub async fn trusted_roots_of<F>(
        _directory: &F,
        _node_key_id: &str,
        _now: chrono::DateTime<chrono::Utc>,
    ) -> Result<Vec<String>, Error>
    where
        F: ciris_persist::federation::FederationDirectory + ?Sized,
    {
        Err(Error::Unsupported {
            method: "trusted_roots_of",
        })
    }
}

/// `federation::precedence` (d5c98b11): the CEG §6.1 order.
pub mod precedence {
    use super::{attestation_type, Attestation};

    /// `references_attestation_id` of a composer's envelope.
    #[must_use]
    pub fn references_attestation_id_from_envelope(envelope: &serde_json::Value) -> Option<&str> {
        envelope
            .get(ciris_persist::federation::envelope::paths::REFERENCES_ATTESTATION_ID)
            .and_then(|v| v.as_str())
    }

    /// One of the three structural composers.
    #[must_use]
    pub fn is_structural_composer(t: &str) -> bool {
        matches!(
            t,
            attestation_type::SUPERSEDES | attestation_type::WITHDRAWS | attestation_type::RECANTS
        )
    }

    /// `RECANTS=3 > WITHDRAWS=2 > SUPERSEDES=1`, else 0.
    #[must_use]
    pub fn composer_rank(t: &str) -> u8 {
        match t {
            attestation_type::RECANTS => 3,
            attestation_type::WITHDRAWS => 2,
            attestation_type::SUPERSEDES => 1,
            _ => 0,
        }
    }

    /// The §6.1 winner of one composer group: rank, then latest
    /// `asserted_at`, then lex-smallest id.
    #[must_use]
    pub fn precedence_winner<'a>(group: &'a [&'a Attestation]) -> Option<&'a Attestation> {
        let (first, rest) = group.split_first()?;
        let mut best = *first;
        for c in rest {
            if wins(c, best) {
                best = c;
            }
        }
        Some(best)
    }

    fn wins(a: &Attestation, b: &Attestation) -> bool {
        let (ra, rb) = (composer_rank(&a.attestation_type), composer_rank(&b.attestation_type));
        if ra != rb {
            return ra > rb;
        }
        if a.asserted_at != b.asserted_at {
            return a.asserted_at > b.asserted_at;
        }
        a.attestation_id < b.attestation_id
    }

    /// The ids retired by a held retraction, over `rows`: a `withdraws` or
    /// `recants` counts only when its attester produced the target (arm 1;
    /// the door's stamps, arms 2-4, are gone with persist's earlier door).
    #[must_use]
    pub fn retired_ids(rows: &[&Attestation]) -> std::collections::HashSet<String> {
        use std::collections::HashMap;
        let by_id: HashMap<&str, &Attestation> =
            rows.iter().map(|r| (r.attestation_id.as_str(), *r)).collect();
        let mut by_target: HashMap<&str, Vec<&Attestation>> = HashMap::new();
        for row in rows {
            if !is_structural_composer(&row.attestation_type) {
                continue;
            }
            let Some(target) = references_attestation_id_from_envelope(&row.attestation_envelope) else {
                continue;
            };
            let retraction = row.attestation_type == attestation_type::WITHDRAWS
                || row.attestation_type == attestation_type::RECANTS;
            if retraction {
                match by_id.get(target) {
                    Some(t) if t.attesting_key_id == row.attesting_key_id => {}
                    _ => continue,
                }
            }
            by_target.entry(target).or_default().push(row);
        }
        let mut dead = std::collections::HashSet::new();
        for (target, composers) in by_target {
            if let Some(w) = precedence_winner(&composers) {
                if w.attestation_type == attestation_type::WITHDRAWS
                    || w.attestation_type == attestation_type::RECANTS
                {
                    dead.insert(target.to_owned());
                }
            }
        }
        dead
    }
}

/// What held revocations say about a statement a key made (d5c98b11
/// `register::KeyStatementStanding`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyStatementStanding {
    /// No held revocation covers it.
    Stands,
    /// A history-bounded revocation covers it.
    SuspectAfterBound,
    /// An unbounded revocation covers the key.
    SuspectUnbounded,
}

impl KeyStatementStanding {
    /// The stable token.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Stands => "stands",
            Self::SuspectAfterBound => "suspect_after_bound",
            Self::SuspectUnbounded => "suspect_unbounded",
        }
    }

    /// Does it put the statement in doubt?
    #[must_use]
    pub const fn is_suspect(&self) -> bool {
        !matches!(self, Self::Stands)
    }
}

/// The fold's answer with its evidence (d5c98b11 `KeyStatementFold`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct KeyStatementFold {
    /// The key.
    pub key_id: String,
    /// The statement instant.
    pub statement_at: chrono::DateTime<chrono::Utc>,
    /// The standing.
    pub standing: KeyStatementStanding,
    /// The covering revocation ids, sorted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub covered_by: Vec<String>,
    /// How many revocations were considered.
    pub considered: usize,
}

/// The pure fold (d5c98b11 `register::fold_key_statement_standing`).
#[must_use]
pub fn fold_key_statement_standing(
    key_id: &str,
    subject: &str,
    revocations: &[Revocation],
    statement_at: chrono::DateTime<chrono::Utc>,
    now: chrono::DateTime<chrono::Utc>,
) -> KeyStatementFold {
    let considered: Vec<&Revocation> = revocations
        .iter()
        .filter(|r| r.revoked_key_sha256_ed25519_raw == subject && r.effective_at <= now)
        .collect();
    let mut covered_by = Vec::new();
    let mut any_unbounded = false;
    for r in &considered {
        if r.suspects_statement_at(statement_at) {
            covered_by.push(r.revocation_id.clone());
            if !r.is_history_bounded() {
                any_unbounded = true;
            }
        }
    }
    covered_by.sort();
    let standing = if covered_by.is_empty() {
        KeyStatementStanding::Stands
    } else if any_unbounded {
        KeyStatementStanding::SuspectUnbounded
    } else {
        KeyStatementStanding::SuspectAfterBound
    };
    KeyStatementFold {
        key_id: key_id.to_owned(),
        statement_at,
        standing,
        covered_by,
        considered: considered.len(),
    }
}

/// `self_roster::vote_envelope` (d5c98b11): an answer to a self-roster
/// proposal, as the earlier JSON row.
#[must_use]
pub fn vote_envelope(identity_key_id: &str, proposal_id: &str, assent: bool) -> serde_json::Value {
    use ciris_persist::federation::self_roster::{COHORT_SELF, DIMENSION_ASSENT};
    // d5c98b11 `self_roster::DIMENSION_OBJECTION` and `reverse_quorum::field`,
    // no longer exported by persist 62.0.
    const DIMENSION_OBJECTION: &str = "objection:raised:v1";
    serde_json::json!({
        "dimension": if assent { DIMENSION_ASSENT } else { DIMENSION_OBJECTION },
        "score": if assent { 1 } else { -1 },
        "confidence": 1,
        "cohort": COHORT_SELF,
        "cohort_key_id": identity_key_id,
        "objects_to_attestation_id": proposal_id,
        "grounds": "",
    })
}
