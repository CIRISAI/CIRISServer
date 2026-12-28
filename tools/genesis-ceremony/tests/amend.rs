//! The amend over the dry run's own software-key genesis, against CIRISVerify
//! v23.8.0. Each successor rule is shown twice: the tool refuses to mint what
//! breaks it, and Verify refuses the same bundle signed without the tool's
//! checks (`sign_payload`).
//!
//! 1. a strict majority of the predecessor's holders (2 of 3), under the keys
//!    it seats, counts for a charter change;
//! 2. changing a holder's recovery commitment needs that holder among the signers;
//! 3. an added holder signs too, and does not count toward (1);
//! 4. a second successor over the same predecessor is refused at mint (two are
//!    a fork).

use std::collections::BTreeMap;

use ciris_genesis_ceremony::amend::{count_needed, mint, sign_payload, AddedHolder, Amend, Changes};
use ciris_genesis_ceremony::check::store_of;
use ciris_genesis_ceremony::dry_run::{run, AmendPlan, DryRun, DryRunOutput};
use ciris_genesis_ceremony::package::load;
use ciris_genesis_ceremony::signer::{CeremonySigner, Custody, SoftwareSigner};
use ciris_verify_core::edition2::accord_halt::{verify_invocation_row, HaltReading, HaltRoster};
use ciris_verify_core::edition2::genesis::{
    find_forks, read_genesis_bundles, Anchor, Fork, GenesisInput, GenesisPlacement, GenesisVerdict, Predecessor,
};
use ciris_verify_core::edition2::recovery::recovery_commitment;
use ciris_verify_core::edition2::{identity_ref_thumbprint, Digest32};

const YEAR_MS: u64 = 31_536_000_000;

fn nonce() -> impl FnMut() -> [u8; 32] {
    let mut n = 0u8;
    move || {
        n += 1;
        [n; 32]
    }
}

fn genesis() -> DryRunOutput {
    run(&DryRun::default(), None).unwrap()
}

fn key(n: u8) -> SoftwareSigner {
    SoftwareSigner::from_seeds(&[n; 32], &[n.wrapping_add(100); 32], None)
}

/// An added holder D1, attested under the genesis's own mock root.
fn new_holder(g: &DryRunOutput, n: u8) -> SoftwareSigner {
    let ed = [n; 32];
    let m = g.ca.attest_member(ed, "D1");
    let mut chain = vec![m.attest_9c_der.clone()];
    chain.extend(m.chain_ders.iter().cloned());
    SoftwareSigner::from_seeds(
        &[n.wrapping_add(50); 32],
        &ed,
        Some(Custody { hardware_class: "YubiKey_5_FIPS".into(), pq_custody: "removable_offline".into(), chain }),
    )
}

fn signers<'a>(g: &'a DryRunOutput, idx: &[usize]) -> Vec<&'a dyn CeremonySigner> {
    idx.iter().map(|i| &g.holder_signers[*i] as &dyn CeremonySigner).collect()
}

/// Verify's reading of `voices` over the Valid genesis, with the rows the
/// genesis and the amend name.
fn read(g: &DryRunOutput, voices: &[Vec<u8>], extra: &BTreeMap<Digest32, Vec<u8>>) -> GenesisVerdict {
    let mut rows = g.ceremony.named_rows();
    rows.extend(extra.iter().map(|(k, v)| (*k, v.clone())));
    let roots = store_of(&g.mock_root_der);
    let preds = [Predecessor::Valid(&g.checked.placement)];
    let r = read_genesis_bundles(&GenesisInput {
        statements: voices,
        rows: &rows,
        anchor: None,
        predecessors: &preds,
        attestation_roots: &roots,
    });
    assert_eq!(r.bundles.len(), 1);
    r.bundles[0].verdict.clone()
}

fn valid(v: &GenesisVerdict) -> &GenesisPlacement {
    match v {
        GenesisVerdict::Valid(p) => p,
        other => panic!("not Valid: {other:?}"),
    }
}

fn count_unmet(v: &GenesisVerdict) {
    match v {
        GenesisVerdict::Nothing(i) => assert_eq!(i.token(), "genesis_bundle_count_unmet", "{i:?}"),
        other => panic!("want genesis_bundle_count_unmet, got {other:?}"),
    }
}

fn scope(s: &str) -> Changes<'static> {
    Changes { add_scope: vec![s.into()], ..Default::default() }
}

#[test]
fn the_dry_run_amend_reads_valid_from_disk_and_not_over_a_broken_predecessor() {
    let dir = tempfile::tempdir().unwrap();
    let g = run(&DryRun { amend: Some(AmendPlan { add_scope: vec!["sub_delegation".into()] }), ..DryRun::default() }, Some(dir.path()))
        .unwrap();
    let pred = &g.checked.placement;
    let (a, placed) = g.amend.as_ref().unwrap();
    assert_eq!((placed.version, placed.prev, placed.family_key_id.as_str()), (2, Some(pred.object_id), pred.family_key_id.as_str()));
    assert!(placed.charter.scope.iter().any(|s| s == "sub_delegation"));
    // A1 and B1 only: 2 of 3, read from the predecessor's own roster.
    assert_eq!(count_needed(pred), 2);
    assert_eq!(a.signers, vec![pred_ir(&g, 0), pred_ir(&g, 1)]);
    assert_eq!(placed.counted.len(), 2);
    for (x, y) in placed.holders.iter().zip(&pred.holders) {
        assert_eq!((x.kid, x.record, x.recovery_commitment), (y.kid, y.record, y.recovery_commitment));
    }
    assert!(placed.retired_holder_keys.is_empty());

    // From disk: the genesis package, then the amend over it.
    let pkg = load(&dir.path().join("package")).unwrap();
    let roots = store_of(&g.mock_root_der);
    let anchor = Anchor::Thumbprints(
        pkg.terms["holders"].as_array().unwrap().iter()
            .map(|h| identity_ref_thumbprint(h["identity_ref"].as_str().unwrap()).unwrap()).collect(),
    );
    let genesis_of = |voices: &[Vec<u8>]| {
        read_genesis_bundles(&GenesisInput { statements: voices, rows: &pkg.rows, anchor: Some(&anchor), predecessors: &[], attestation_roots: &roots })
            .bundles.remove(0)
    };
    let first = genesis_of(&pkg.voices);
    let p1 = valid(&first.verdict).clone();
    let amend_voices: Vec<Vec<u8>> =
        (0..2).map(|i| std::fs::read(dir.path().join(format!("amend/voice-{i}.cose"))).unwrap()).collect();
    let over = |preds: &[Predecessor<'_>]| {
        read_genesis_bundles(&GenesisInput { statements: &amend_voices, rows: &pkg.rows, anchor: None, predecessors: preds, attestation_roots: &roots })
            .bundles.remove(0)
    };
    let r = over(&[Predecessor::Valid(&p1)]);
    assert!(r.refused.is_empty());
    assert_eq!(valid(&r.verdict).version, 2);
    assert!(matches!(&over(&[]).verdict, GenesisVerdict::Waiting(w) if w.prev == Some(p1.object_id)));

    // A broken predecessor (one voice dropped; or one signature flipped) is
    // held and not Valid: the amend over it is genesis_bundle_prev_not_valid.
    let mut flipped = pkg.voices.clone();
    let n = flipped[0].len();
    flipped[0][n - 1] ^= 1;
    for broken in [pkg.voices[..2].to_vec(), flipped] {
        let b = genesis_of(&broken);
        assert!(!matches!(b.verdict, GenesisVerdict::Valid(_)));
        match over(&[Predecessor::NotValid(b.object_id)]).verdict {
            GenesisVerdict::Nothing(i) => assert_eq!(i.token(), "genesis_bundle_prev_not_valid"),
            other => panic!("want genesis_bundle_prev_not_valid, got {other:?}"),
        }
    }
}

fn pred_ir(g: &DryRunOutput, i: usize) -> String {
    g.holder_signers[i].identity_ref()
}

#[test]
fn rule_1_a_strict_majority_under_the_seated_keys() {
    let g = genesis();
    let pred = &g.checked.placement;
    let t1 = pred.asserted_at + 1000;
    let ok = mint(pred, &scope("sub_delegation"), &signers(&g, &[0, 1]), t1, &[], YEAR_MS, nonce()).unwrap();
    assert_eq!(valid(&read(&g, &ok.voices, &ok.rows)).counted.len(), 2);
    // One of three is short: refused at mint, and Verify agrees.
    assert!(mint(pred, &scope("sub_delegation"), &signers(&g, &[0]), t1, &[], YEAR_MS, nonce()).is_err());
    count_unmet(&read(&g, &ok.voices[..1], &ok.rows));
    // A rotated key (a fresh key) is no voice; Verify refuses it alone.
    let rotated = key(77);
    let mut s = signers(&g, &[0]);
    s.push(&rotated);
    assert!(mint(pred, &scope("sub_delegation"), &s, t1, &[], YEAR_MS, nonce()).is_err());
    let mut v = ok.voices[..1].to_vec();
    v.extend(sign_payload(&pred.family_key_id, &ok.payload, &[&rotated as &dyn CeremonySigner]).unwrap());
    count_unmet(&read(&g, &v, &ok.rows));
    // Changes nothing, owner-only scope, instant not later: refused.
    assert!(mint(pred, &Changes::default(), &signers(&g, &[0, 1]), t1, &[], YEAR_MS, nonce()).is_err());
    assert!(mint(pred, &scope("infra:network_presence"), &signers(&g, &[0, 1]), t1, &[], YEAR_MS, nonce()).is_err());
    assert!(mint(pred, &scope("sub_delegation"), &signers(&g, &[0, 1]), pred.asserted_at, &[], YEAR_MS, nonce()).is_err());
}

#[test]
fn rule_2_a_changed_commitment_needs_its_holders_signature() {
    let g = genesis();
    let pred = &g.checked.placement;
    let t1 = pred.asserted_at + 1000;
    let new_rk = key(31).public_key().clone();
    let c1 = pred_ir(&g, 2);
    let a1 = pred_ir(&g, 0);
    // A1 re-commits, A1 and B1 sign: Valid, A1's commitment moves, the others stand.
    let ch = Changes { recommit: vec![(a1.clone(), new_rk.clone())], ..Default::default() };
    let ok = mint(pred, &ch, &signers(&g, &[0, 1]), t1, &[], YEAR_MS, nonce()).unwrap();
    let p = read(&g, &ok.voices, &ok.rows);
    let p = valid(&p);
    let want = recovery_commitment(core::slice::from_ref(&new_rk));
    assert_eq!(p.charter.recovery_commitments[&a1], want);
    assert_eq!(p.charter.recovery_commitments[&c1], pred.charter.recovery_commitments[&c1]);
    // C1 re-commits while only A1 and B1 sign: refused at mint ...
    let ch = Changes { recommit: vec![(c1.clone(), new_rk.clone())], ..Default::default() };
    assert!(mint(pred, &ch, &signers(&g, &[0, 1]), t1, &[], YEAR_MS, nonce()).is_err());
    // ... and Verify agrees: the same payload (minted with C1 signing), with C1's voice removed.
    let with_c1 = mint(pred, &ch, &signers(&g, &[0, 1, 2]), t1, &[], YEAR_MS, nonce()).unwrap();
    valid(&read(&g, &with_c1.voices, &with_c1.rows));
    count_unmet(&read(&g, &with_c1.voices[..2], &with_c1.rows));
    // A commitment the lineage already named (B1's) never returns, and none over a signing key.
    let ch = Changes { recommit: vec![(a1.clone(), g.holder_signers[1].public_key().clone())], ..Default::default() };
    assert!(mint(pred, &ch, &signers(&g, &[0, 1]), t1, &[], YEAR_MS, nonce()).is_err());
}

#[test]
fn rule_3_an_added_holder_signs_and_does_not_count() {
    let g = genesis();
    let pred = &g.checked.placement;
    let t1 = pred.asserted_at + 1000;
    let d = new_holder(&g, 41);
    // A1, B1 and D1: Valid, four holders; D1's own record cited; D1's halt verifies under the new roster.
    let ok = mint(pred, &add(&d), &signers(&g, &[0, 1]), t1, &[], YEAR_MS, nonce()).unwrap();
    assert_eq!(ok.signers.len(), 3);
    let v = read(&g, &ok.voices, &ok.rows);
    let p = valid(&v);
    assert_eq!(p.holders.len(), 4);
    assert!(p.holders.iter().any(|h| h.identity_ref == d.identity_ref()));
    assert_eq!(ok.halts.len(), 1);
    let roster = HaltRoster::from_placement(p);
    assert!(matches!(verify_invocation_row(&ok.halts[0], &roster), HaltReading::Valid(_)));
    // D1 offered as a counting signer: refused at mint (it never counts).
    let mut s = signers(&g, &[0]);
    s.push(&d);
    assert!(mint(pred, &add(&d), &s, t1, &[], YEAR_MS, nonce()).is_err());
    // A1 alone with D1: short of 2 of 3 at mint, and Verify agrees (D1 does not count).
    assert!(mint(pred, &add(&d), &signers(&g, &[0]), t1, &[], YEAR_MS, nonce()).is_err());
    let a1_and_d: Vec<Vec<u8>> = vec![ok.voices[0].clone(), ok.voices[2].clone()];
    count_unmet(&read(&g, &a1_and_d, &ok.rows));
    // A1 and B1 without D1's own signature: Verify refuses (the tool always adds it).
    count_unmet(&read(&g, &ok.voices[..2], &ok.rows));
}

fn add(d: &SoftwareSigner) -> Changes<'_> {
    Changes {
        add_holders: vec![AddedHolder { name: "D1".into(), signer: d, recovery_key: key(42).public_key().clone() }],
        ..Default::default()
    }
}

#[test]
fn rule_4_one_successor_per_predecessor() {
    let g = genesis();
    let pred = &g.checked.placement;
    let t1 = pred.asserted_at + 1000;
    let first: Amend = mint(pred, &scope("sub_delegation"), &signers(&g, &[0, 1]), t1, &[], YEAR_MS, nonce()).unwrap();
    let known = [(pred.object_id, first.object_id)];
    let e = mint(pred, &scope("assure:other"), &signers(&g, &[1, 2]), t1 + 1, &known, YEAR_MS, nonce()).err().unwrap();
    assert!(e.contains("already exists"), "{e}");
    // A successor of another predecessor is no bar.
    let other = [([9u8; 32], first.object_id)];
    assert!(mint(pred, &scope("assure:other"), &signers(&g, &[1, 2]), t1 + 1, &other, YEAR_MS, nonce()).is_ok());
    // Why: two counted successors of one bundle are a fork in Verify.
    let second = mint(pred, &scope("assure:other"), &signers(&g, &[1, 2]), t1 + 1, &[], YEAR_MS, nonce()).unwrap();
    let a = read(&g, &first.voices, &first.rows);
    let b = read(&g, &second.voices, &second.rows);
    let forks = find_forks(&[pred, valid(&a), valid(&b)]);
    assert!(matches!(forks.as_slice(), [Fork::Successors { prev, .. }] if *prev == pred.object_id), "{forks:?}");
}
