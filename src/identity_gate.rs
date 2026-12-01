//! **One federation identity per node, hybrid on both halves** — checked at boot,
//! refused if not (CIRISServer#380).
//!
//! # Why this is a boot error and not a warning
//!
//! Everything downstream assumes the persist Engine's signer and this process's
//! federation signer ARE the same key. On the standalone binary that is true by
//! construction — `build_engine` is handed the same `signer`. In the **embedded
//! fold** the Engine arrives from the host process, and until this gate nothing
//! ever checked it.
//!
//! When they differ the node boots, looks healthy, and cannot federate:
//! `cfg.key_id` names the ENGINE's identity (CIRISServer#315) while
//! `publish_self_identity_occurrence` signs with the COMPOSE seed. The occurrence
//! fails its own scrub-signature, never publishes, so no peer can seal to this
//! node, KEX never becomes authoritative, and every announce is admitted as
//! advisory routing-hint only. Traces are produced perfectly and delivered
//! nowhere.
//!
//! The upstream signature of this is the part worth internalising: **zero arrivals
//! and zero rejections.** Nothing is refused because nothing is ever attributable.
//! There is no error to grep for on either side — which is why it cost 71 hours as
//! CIRISAgent#1009 and a second full investigation as CIRISServer#380, both ending
//! at the same sentence: *a second identity was minted locally alongside the one
//! the fabric verifies against.*
//!
//! A node with two identities is misconfigured. There is no reading under which
//! continuing is better than a boot error that names both seeds.
//!
//! # Why public keys, not key_ids
//!
//! The derived `key_id` is `derive_key_id(alias, ed25519_pubkey)` — it folds in the
//! keystore alias. Two *names* for one key would read as a fork and this gate would
//! block a correct node. Two *keys* is the defect; two labels is not. So the
//! comparison is on raw public-key bytes.

use std::path::Path;





#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn facts<'a>(
        engine_ed: &'a [u8],
        compose_ed: &'a [u8],
        engine_pqc: Option<&'a [u8]>,
        compose_pqc: &'a [u8],
        seed: &'a Path,
        pqc_seed: &'a Path,
    ) -> IdentityFacts<'a> {
        IdentityFacts {
            engine_ed,
            compose_ed,
            engine_pqc,
            compose_pqc,
            key_id: "ciris-agent-bootstrap-ecyk3eihcj",
            seed_path: seed,
            pqc_seed_path: pqc_seed,
        }
    }

    fn paths() -> (PathBuf, PathBuf) {
        (
            PathBuf::from("/var/lib/ciris/identity/ed25519.seed"),
            PathBuf::from("/var/lib/ciris/identity/ml_dsa_65.seed"),
        )
    }

    /// The standalone binary: Engine built FROM the compose signer, so both halves
    /// are the same key. This must pass, or the gate bricks every healthy node.
    #[test]
    fn one_identity_hybrid_passes() {
        let (s, p) = paths();
        let f = facts(b"ED-A", b"ED-A", Some(b"PQ-A"), b"PQ-A", &s, &p);
        assert!(check(&f).is_ok(), "a correctly composed node must boot");
    }

    /// The classical fork.
    #[test]
    fn forked_ed25519_is_refused() {
        let (s, p) = paths();
        let f = facts(b"ED-A", b"ED-B", Some(b"PQ-A"), b"PQ-A", &s, &p);
        let e = check(&f).unwrap_err().to_string();
        assert!(e.contains("TWO FEDERATION IDENTITIES"), "{e}");
        assert!(
            e.contains("ZERO arrivals and ZERO 401s"),
            "names the symptom: {e}"
        );
    }

    /// THE #380 CASE. Classical halves agree; only the PQC seed forked. A gate
    /// that stopped at Ed25519 would pass this — and this is the one that shipped.
    #[test]
    fn forked_pqc_alone_is_refused() {
        let (s, p) = paths();
        let f = facts(b"ED-A", b"ED-A", Some(b"PQ-A"), b"PQ-B", &s, &p);
        let e = check(&f).unwrap_err().to_string();
        assert!(e.contains("TWO POST-QUANTUM IDENTITIES"), "{e}");
    }

    /// Always hybrid, end to end.
    #[test]
    fn classical_only_is_refused() {
        let (s, p) = paths();
        let f = facts(b"ED-A", b"ED-A", None, b"PQ-A", &s, &p);
        let e = check(&f).unwrap_err().to_string();
        assert!(e.contains("CLASSICAL-ONLY"), "{e}");
    }

    /// Every refusal must carry the copy-pasteable fix AND both canonical seed
    /// paths. An error that only diagnoses leaves the reader where it found them —
    /// and this one has already been reached twice by people who had correctly
    /// diagnosed it and still could not act.
    #[test]
    fn every_refusal_names_the_fix_and_both_seeds() {
        let (s, p) = paths();
        let cases: Vec<IdentityFacts<'_>> = vec![
            facts(b"ED-A", b"ED-B", Some(b"PQ-A"), b"PQ-A", &s, &p),
            facts(b"ED-A", b"ED-A", Some(b"PQ-A"), b"PQ-B", &s, &p),
            facts(b"ED-A", b"ED-A", None, b"PQ-A", &s, &p),
        ];
        assert_eq!(cases.len(), 3, "all three refusal paths are covered");
        for (i, f) in cases.iter().enumerate() {
            let e = check(f).unwrap_err().to_string();
            assert!(e.contains("THE FIX"), "case {i} must state the remedy: {e}");
            assert!(
                e.contains("ed25519.seed"),
                "case {i} must name the classical seed"
            );
            assert!(
                e.contains("ml_dsa_65.seed"),
                "case {i} must name the PQC seed"
            );
            assert!(
                e.contains("local_pqc_key_path"),
                "case {i} must show the actual constructor kwarg to change"
            );
            assert!(
                e.contains("CIRISServer#380"),
                "case {i} must be traceable to the investigation"
            );
        }
    }
}
