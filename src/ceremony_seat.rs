//! Seating new serve nodes in a later genesis bundle (0.7.0; Eric 2026-12-14:
//! "get 0.7.0 done, then we deploy, then one ceremony").
//!
//! Adding a canonical is a successor bundle, version n+1 over the head in
//! force (CC 2.6.1.11), counted by a strict majority of the predecessor's
//! holders. Each new seat signs its own two rows on its host
//! (`POST /v1/ceremony/pipeline/seat-drafts`); [`seat_bundle_terms`] builds the
//! successor's terms from the head and those rows; each holder signs
//! `ceremony::bundle_voice_draft(holder_key, &terms)`; the voices and the new
//! rows go through `genesis::put_genesis_bundle(…, None)`.
//!
//! The terms keep everything of the head (family, holders, recovery
//! commitments, scope, halt fuse) and add the new seats to `serve_nodes` and
//! their record and binding to `cites`. A head whose charter names
//! transparency services or an attach window is refused: `BundleTerms` on
//! persist 62.10 has no member for them, and a successor that dropped them
//! would change the charter.

use ciris_persist::ceremony::{BundleTerms, CharterSuites, Digest32};
use ciris_verify_core::edition2::genesis::GenesisPlacement;

/// A seat the successor adds: its identity-ref and its two rows' ids.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewSeat {
    /// The seat's identity-ref.
    pub identity_ref: String,
    /// Its `key:record` row id.
    pub record: Digest32,
    /// Its seat binding row id.
    pub binding: Digest32,
}

/// The successor's terms over `head`, adding `seats`, asserted at `t_ms`.
///
/// # Errors
/// An instant not after the head's, no seat to add, a seat already seated or
/// holding, an existing seat whose record ends before `t_ms`, or a charter
/// member the terms cannot carry.
pub fn seat_bundle_terms(head: &GenesisPlacement, seats: &[NewSeat], t_ms: u64) -> Result<BundleTerms, String> {
    if seats.is_empty() {
        return Err("no seat to add".into());
    }
    if t_ms <= head.asserted_at {
        return Err("the successor's asserted_at must be later than the head's".into());
    }
    let c = &head.charter;
    if !c.transparency_services.is_empty()
        || c.attach_window_secs.is_some()
        || c.receipt_cadence_secs.is_some()
        || c.receipt_quorum.is_some()
    {
        return Err("the head's charter names transparency members, which these terms cannot carry".into());
    }
    for s in &head.seats {
        if s.valid_until <= t_ms {
            return Err(format!("seat {}'s record ends before the successor's instant: re-seat it first", s.identity_ref));
        }
    }
    let mut serve_nodes: Vec<String> = head.seats.iter().map(|s| s.identity_ref.clone()).collect();
    let mut cites: Vec<Digest32> = head.holders.iter().map(|h| h.record).collect();
    for s in &head.seats {
        cites.push(s.record);
        cites.push(s.binding);
    }
    for n in seats {
        if serve_nodes.contains(&n.identity_ref) {
            return Err(format!("{} is already a seat", n.identity_ref));
        }
        if head.holders.iter().any(|h| h.identity_ref == n.identity_ref) {
            return Err(format!("{} is a holder; a holder is not a seat", n.identity_ref));
        }
        serve_nodes.push(n.identity_ref.clone());
        cites.push(n.record);
        cites.push(n.binding);
    }
    cites.sort_unstable();
    cites.dedup();
    Ok(BundleTerms {
        version: u64::from(head.version) + 1,
        prev: Some(head.object_id),
        asserted_at_ms: t_ms,
        family_key_id: head.family_key_id.clone(),
        holders: head.holders.iter().map(|h| h.identity_ref.clone()).collect(),
        serve_nodes,
        cites,
        recovery_commitments: c.recovery_commitments.iter().map(|(k, v)| (k.clone(), *v)).collect(),
        scope: c.scope.clone(),
        halt_fuse_secs: c.halt_fuse_secs,
        // A successor carries its predecessor's suites (persist 63.3,
        // CIRISPersist#1353); a head that names none writes none.
        suites: c
            .suites
            .as_ref()
            .map(CharterSuites::of_charter)
            .transpose()
            .map_err(|e| format!("the head's charter.suites: {e}"))?,
    })
}
