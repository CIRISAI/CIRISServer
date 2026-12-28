//! The REAL 21-Nov package (`CIRISConstitution/genesis/humanity-accord-v1/
//! package`), read only, through CIRISVerify v23.8.0's genesis reader under
//! the production (baked) attestation roots and the holders' thumbprints.
//! Nothing is written there. Skips, saying so, where the record is absent.

use std::path::{Path, PathBuf};

use ciris_genesis_ceremony::amend::{count_needed, successor_payload};
use ciris_genesis_ceremony::package::load;
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::genesis::{read_genesis_bundles, Anchor, GenesisInput, GenesisVerdict};
use ciris_verify_core::edition2::{identity_ref_thumbprint, verify_row_statement, Verdict};
use ciris_verify_core::trust_anchor_store::baked;

const SHA256SUMS_SHA: &str = "8569a30a7519347154133a28a0fe4bfcd523ac4e389ac8b1bdbf0ffbefc6b41f";

fn record() -> Option<PathBuf> {
    let p = std::env::var("CIRIS_GENESIS_RECORD").map(PathBuf::from).unwrap_or_else(|_| {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../CIRISConstitution/genesis/humanity-accord-v1/package")
    });
    p.join("terms.json").exists().then_some(p)
}

#[test]
fn the_21_nov_package_through_verify_v23_8_0() {
    let Some(dir) = record() else {
        eprintln!("SKIP: no 21-Nov record");
        return;
    };
    // The bytes are the timestamped ones.
    use sha2::Digest as _;
    let sums = std::fs::read(dir.join("SHA256SUMS")).unwrap();
    assert_eq!(hex::encode(sha2::Sha256::digest(&sums)), SHA256SUMS_SHA, "SHA256SUMS is not the timestamped one");
    for line in String::from_utf8(sums).unwrap().lines() {
        let (h, name) = line.split_once("  ").unwrap();
        assert_eq!(hex::encode(sha2::Sha256::digest(std::fs::read(dir.join(name)).unwrap())), h, "{name}");
    }

    let p = load(&dir).unwrap();
    assert_eq!((p.voices.len(), p.rows.len()), (3, 5));

    // No statement carries anything in its unprotected header (so no receipt,
    // and `receipt_no_instant` has nothing to read).
    for b in p.voices.iter().chain(p.rows.values()) {
        let Ok(Value::Tag(18, inner)) = cde::decode(b) else { panic!("not COSE_Sign1") };
        assert_eq!(inner.as_array().unwrap()[1], Value::Map(vec![]), "an unprotected header member");
    }
    // Each named row alone: every one is a structurally valid row (Waiting
    // only on its key, which no directory is given here).
    for (id, b) in &p.rows {
        let none: std::collections::BTreeMap<_, ciris_crypto::composite::CompositePublicKey> = Default::default();
        let v = verify_row_statement(b, &none);
        assert!(matches!(v, Verdict::Waiting { .. }), "row {}: {v:?}", hex::encode(id));
    }

    let anchor = Anchor::Thumbprints(
        p.terms["holders"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| identity_ref_thumbprint(h["identity_ref"].as_str().unwrap()).unwrap())
            .collect(),
    );
    let roots = baked::default_store();
    let r = read_genesis_bundles(&GenesisInput {
        statements: &p.voices,
        rows: &p.rows,
        anchor: Some(&anchor),
        predecessors: &[],
        attestation_roots: &roots,
    });
    let top: Vec<(usize, &str)> = r.refused.iter().map(|x| (x.index, x.fault.token())).collect();
    eprintln!("21-Nov: statements refused before grouping: {top:?}");
    assert_eq!(r.bundles.len(), 1, "one object");
    let b = &r.bundles[0];
    let refused: Vec<(usize, &str)> = b.refused.iter().map(|x| (x.index, x.fault.token())).collect();
    let verdict = match &b.verdict {
        GenesisVerdict::Valid(_) => "valid".to_owned(),
        GenesisVerdict::Invalid(m) => format!("invalid genesis_bundle_malformed / {}", m.reason()),
        GenesisVerdict::Waiting(w) => format!("waiting {w:?}"),
        GenesisVerdict::Nothing(i) => format!("nothing {} / {:?} ({i:?})", i.token(), i.detail()),
    };
    eprintln!("21-Nov: object {} verdict: {verdict}; statements refused: {refused:?}", hex::encode(b.object_id));
    assert_eq!(hex::encode(b.object_id), p.terms["bundle_object_id"].as_str().unwrap());
    assert!(top.is_empty() && refused.is_empty(), "refused: {top:?} {refused:?}");
    let GenesisVerdict::Valid(pl) = &b.verdict else { panic!("21-Nov is not Valid: {verdict}") };
    assert_eq!(pl.counted.len(), 3);
    assert_eq!(pl.seats.len(), 1);
    eprintln!(
        "21-Nov: Valid; holders {}, seats {}, scope {:?}; the successor needs {} of {}",
        pl.holders.len(),
        pl.seats.len(),
        pl.charter.scope,
        count_needed(pl),
        pl.holders.len()
    );

    // The successor's payload over it (built in memory, never signed here).
    let s = successor_payload(pl, &["sub_delegation".to_owned()], pl.asserted_at + 1000).unwrap();
    assert_eq!(s.get_text("version").and_then(Value::as_u64), Some(2));
}
