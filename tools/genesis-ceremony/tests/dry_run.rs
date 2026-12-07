//! The dry run's output, read from disk exactly as a node would read a
//! published package, through CIRISVerify v23.8.0's own readers; the
//! constraints of the 2026-11-29 ruling, each refused at mint; and the shape
//! of every object against the 21-Nov record.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use ciris_genesis_ceremony::ceremony::{Ceremony, HolderInput, SeatInput, Terms, Transport};
use ciris_genesis_ceremony::check::store_of;
use ciris_genesis_ceremony::dry_run::{run, DryRun};
use ciris_genesis_ceremony::signer::{Custody, SoftwareSigner};
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::accord_halt::{verify_invocation_row, HaltReading, HaltRoster, InvokeKind};
use ciris_verify_core::edition2::fedcode::Hint;
use ciris_verify_core::edition2::genesis::{
    read_genesis_bundles, Anchor, CustodyFault, GenesisInput, GenesisVerdict, Inconclusive,
};
use ciris_verify_core::edition2::{identity_ref_thumbprint, row_id, Digest32};
use ciris_verify_core::trust_anchor_store::baked;
use serde_json::Value as J;

fn read(p: &Path) -> Vec<u8> {
    fs::read(p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

fn json(p: &Path) -> J {
    serde_json::from_slice(&read(p)).unwrap()
}

/// The row id of a row statement, from its own bytes.
fn row_id_of(bytes: &[u8]) -> Digest32 {
    let Ok(Value::Tag(18, inner)) = cde::decode(bytes) else { panic!("not COSE_Sign1") };
    let a = inner.as_array().unwrap();
    let prot = cde::decode(a[0].as_bytes().unwrap()).unwrap();
    let payload_b = a[2].as_bytes().unwrap();
    let payload = cde::decode(payload_b).unwrap();
    row_id(
        prot.get_int(-70001).unwrap().as_text().unwrap(),
        prot.get_int(-70002).unwrap().as_text().unwrap(),
        prot.get_int(15).unwrap().get_int(2).unwrap().as_text().unwrap(),
        payload.get_text("author").and_then(Value::as_text),
        payload_b,
    )
}

fn files(dir: &Path, prefix: &str) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.file_name().unwrap().to_string_lossy().starts_with(prefix))
        .collect();
    v.sort();
    v
}

struct Package {
    voices: Vec<Vec<u8>>,
    rows: BTreeMap<Digest32, Vec<u8>>,
    halts: Vec<Vec<u8>>,
    terms: J,
    root: Vec<u8>,
}

fn load(out: &Path) -> Package {
    let pkg = out.join("package");
    let mut rows = BTreeMap::new();
    for prefix in ["holder-record-", "seat-record-", "seat-binding-"] {
        for f in files(&pkg, prefix) {
            let b = read(&f);
            rows.insert(row_id_of(&b), b);
        }
    }
    Package {
        voices: files(&pkg, "voice-").iter().map(|f| read(f)).collect(),
        rows,
        halts: files(&out.join("sealed"), "halt-SEALED-").iter().map(|f| read(f)).collect(),
        terms: json(&pkg.join("terms.json")),
        root: read(&out.join("DRY-RUN-mock-attestation-root.der")),
    }
}

fn thumbprint_anchor(terms: &J) -> Anchor {
    Anchor::Thumbprints(
        terms["holders"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| identity_ref_thumbprint(h["identity_ref"].as_str().unwrap()).unwrap())
            .collect(),
    )
}

#[test]
fn the_dry_run_package_reads_valid_in_verify() {
    let dir = tempfile::tempdir().unwrap();
    run(&DryRun::default(), Some(dir.path())).unwrap();
    let p = load(dir.path());
    assert_eq!(p.voices.len(), 3);
    assert_eq!(p.rows.len(), 5, "three holder records, a seat record, a seat binding");
    assert_eq!(p.halts.len(), 3);
    let roots = store_of(&p.root);

    // Under the holders' thumbprints (the release's default anchor) and under
    // the bundle's object id: Valid, every holder counted, the seat canonical.
    let oid = p.terms["bundle_object_id"].as_str().unwrap().to_owned();
    for anchor in [thumbprint_anchor(&p.terms), Anchor::ObjectId(hex::decode(&oid).unwrap().try_into().unwrap())] {
        let r = read_genesis_bundles(&GenesisInput {
            statements: &p.voices,
            rows: &p.rows,
            anchor: Some(&anchor),
            predecessors: &[],
            attestation_roots: &roots,
        });
        assert!(r.refused.is_empty(), "{:?}", r.refused);
        assert_eq!(r.bundles.len(), 1);
        let b = &r.bundles[0];
        assert!(b.refused.is_empty(), "{:?}", b.refused);
        assert_eq!(hex::encode(b.object_id), oid);
        let GenesisVerdict::Valid(pl) = &b.verdict else { panic!("not Valid: {:?}", b.verdict) };
        assert_eq!(pl.version, 1);
        assert!(pl.prev.is_none());
        assert_eq!(pl.counted.len(), 3);
        assert_eq!(pl.holders.len(), 3);
        assert_eq!(pl.seats.len(), 1);
        let seat = &pl.seats[0];
        assert!(pl.is_canonical(&seat.identity_ref));
        assert!(seat.dial_hints.iter().any(|h| matches!(h, Hint::Tcp { .. })));
        assert_eq!(pl.charter.halt_fuse(), 86_400);
        assert!(pl.charter.transparency_services.is_empty());

        // Every pre-signed halt verifies under the keys this first bundle seats.
        let roster = HaltRoster::from_placement(pl);
        let mut by = BTreeSet::new();
        for h in &p.halts {
            match verify_invocation_row(h, &roster) {
                HaltReading::Valid(row) => {
                    assert_eq!(row.kind(), InvokeKind::Constitutional);
                    by.insert(row.author().to_owned());
                },
                other => panic!("a halt does not verify: {other:?}"),
            }
        }
        assert_eq!(by, pl.holders.iter().map(|h| h.identity_ref.clone()).collect());
    }

    // No anchor: nothing is rooted.
    let r = read_genesis_bundles(&GenesisInput {
        statements: &p.voices,
        rows: &p.rows,
        anchor: None,
        predecessors: &[],
        attestation_roots: &roots,
    });
    assert!(matches!(r.bundles[0].verdict, GenesisVerdict::Nothing(Inconclusive::NotAnchored)));
}

#[test]
fn the_production_roots_refuse_a_dry_run() {
    let dir = tempfile::tempdir().unwrap();
    run(&DryRun::default(), Some(dir.path())).unwrap();
    let p = load(dir.path());
    let roots = baked::default_store();
    let r = read_genesis_bundles(&GenesisInput {
        statements: &p.voices,
        rows: &p.rows,
        anchor: Some(&thumbprint_anchor(&p.terms)),
        predecessors: &[],
        attestation_roots: &roots,
    });
    assert!(
        matches!(
            &r.bundles[0].verdict,
            GenesisVerdict::Nothing(Inconclusive::HolderCustody { fault: CustodyFault::ChainInvalid, .. })
        ),
        "{:?}",
        r.bundles[0].verdict
    );
}

#[test]
fn the_package_files_and_their_sums() {
    let dir = tempfile::tempdir().unwrap();
    run(&DryRun::default(), Some(dir.path())).unwrap();
    let pkg = dir.path().join("package");
    let mut names: Vec<String> =
        fs::read_dir(&pkg).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    names.sort();
    // The 21-Nov package's layout, file for file.
    let want: Vec<&str> = vec![
        "SHA256SUMS",
        "WITHHELD.txt",
        "canonical-1.transport.json",
        "ceremony.json",
        "holder-record-0.cose",
        "holder-record-1.cose",
        "holder-record-2.cose",
        "key_material.json",
        "seat-binding-0.cose",
        "seat-record-0.cose",
        "terms.json",
        "trace.json",
        "voice-0.cose",
        "voice-1.cose",
        "voice-2.cose",
    ];
    assert_eq!(names, want);
    let sums = String::from_utf8(read(&pkg.join("SHA256SUMS"))).unwrap();
    let mut n = 0;
    for line in sums.lines() {
        let (h, name) = line.split_once("  ").unwrap();
        use sha2::Digest as _;
        assert_eq!(hex::encode(sha2::Sha256::digest(read(&pkg.join(name)))), h, "{name}");
        n += 1;
    }
    assert_eq!(n, want.len() - 1);
    // The halts are not in the package; the trace carries their decoding and
    // hash, never their bytes.
    let t = json(&pkg.join("trace.json"));
    let halts: Vec<&J> =
        t["statements"].as_array().unwrap().iter().filter(|s| s["kind"] == "accord:invoke:constitutional").collect();
    assert_eq!(halts.len(), 3);
    assert!(halts.iter().all(|s| s["cose_hex"].is_null()));
    assert_eq!(files(&dir.path().join("sealed"), "halt-SEALED-").len(), 3);
}

// ---- the shape of each object against the 21-Nov record ----------------------------------------------------

const REAL: &str = "../../../CIRISConstitution/genesis/humanity-accord-v1/package";

fn real_dir() -> Option<PathBuf> {
    let p = std::env::var("CIRIS_GENESIS_RECORD").map(PathBuf::from).unwrap_or_else(|_| {
        Path::new(env!("CARGO_MANIFEST_DIR")).join(REAL)
    });
    p.join("trace.json").exists().then_some(p)
}

/// The shape of a decoded value: map keys and the type of each leaf, with
/// arrays reduced to the shape of their first element.
fn shape(v: &J) -> J {
    match v {
        J::Object(m) if m.len() == 1 && m.contains_key("hex") => J::String("bytes".into()),
        // A key that is an identity reference is data (whose commitment), not shape.
        J::Object(m) => J::Object(
            m.iter()
                .map(|(k, x)| {
                    let k = if k.starts_with("urn:ietf:params:oauth:ckt:sha-256:") { "<identity-ref>".into() } else { k.clone() };
                    (k, shape(x))
                })
                .collect(),
        ),
        J::Array(a) => J::Array(a.first().map(shape).into_iter().collect()),
        J::String(_) => J::String("text".into()),
        J::Number(_) => J::String("int".into()),
        J::Bool(_) => J::String("bool".into()),
        J::Null => J::Null,
    }
}

fn sorted_keys(v: &J) -> J {
    match v {
        J::Object(m) => {
            let b: BTreeMap<String, J> = m.iter().map(|(k, x)| (k.clone(), sorted_keys(x))).collect();
            serde_json::to_value(b).unwrap()
        },
        J::Array(a) => J::Array(a.iter().map(sorted_keys).collect()),
        x => x.clone(),
    }
}

#[test]
fn every_object_has_the_shape_of_the_21_nov_record() {
    let Some(real) = real_dir() else {
        eprintln!("SKIP: the 21-Nov record is not at {REAL} (set CIRIS_GENESIS_RECORD)");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    run(&DryRun::default(), Some(dir.path())).unwrap();
    let ours = json(&dir.path().join("package/trace.json"));
    let theirs = json(&real.join("trace.json"));
    let a = ours["statements"].as_array().unwrap();
    let b = theirs["statements"].as_array().unwrap();
    assert_eq!(a.len(), b.len());
    for (x, y) in a.iter().zip(b) {
        let what = format!("step {} {} #{}", y["step"], y["kind"], y["index"]);
        assert_eq!((x["step"].clone(), x["kind"].clone(), x["index"].clone(), x["file"].clone()),
                   (y["step"].clone(), y["kind"].clone(), y["index"].clone(), y["file"].clone()), "{what}");
        assert_eq!(sorted_keys(&shape(&x["protected"])), sorted_keys(&shape(&y["protected"])), "{what}: protected");
        let mut xp = shape(&x["payload"]);
        let mut yp = shape(&y["payload"]);
        // The ruling's one change since 21 Nov: a serve seat's binding carries
        // a tcp dial hint (the 21-Nov binding carried tcp hints already), and
        // the dry run's seat has two where 21-Nov's had three: shape only.
        for p in [&mut xp, &mut yp] {
            if let Some(d) = p.get_mut("dial_hints") {
                *d = J::String("dial_hints".into());
            }
        }
        assert_eq!(sorted_keys(&xp), sorted_keys(&yp), "{what}: payload");
        assert_eq!(x["signature_len"], y["signature_len"], "{what}");
        assert_eq!(x["protected"]["alg"], y["protected"]["alg"]);
        assert_eq!(x["protected"]["typ"], y["protected"]["typ"]);
        assert_eq!(x["protected"].get("content_type"), y["protected"].get("content_type"));
        assert_eq!(x["protected"].get("-70001"), y["protected"].get("-70001"));
        assert_eq!(x["protected"].get("-70002"), y["protected"].get("-70002"));
    }
    // Every published file of the record has its counterpart.
    for e in fs::read_dir(&real).unwrap() {
        let name = e.unwrap().file_name().to_string_lossy().into_owned();
        assert!(dir.path().join("package").join(&name).exists(), "no {name}");
    }
    for f in ["ceremony.json", "terms.json", "key_material.json", "canonical-1.transport.json"] {
        let x = json(&dir.path().join("package").join(f));
        let y = json(&real.join(f));
        assert_eq!(sorted_keys(&shape(&x)), sorted_keys(&shape(&y)), "{f}");
    }
}

/// `formal/ceremony/check_trace.py`, the Constitution's own checker of a
/// ceremony's output, over the dry run's trace: every invariant holds.
#[test]
fn check_trace_accepts_the_dry_run() {
    let checker = std::env::var("CIRIS_CHECK_TRACE").map(PathBuf::from).unwrap_or_else(|_| {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../CIRISConstitution/formal/ceremony/check_trace.py")
    });
    if !checker.exists() {
        eprintln!("SKIP: no check_trace.py at {}", checker.display());
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    run(&DryRun::default(), Some(dir.path())).unwrap();
    let trace = dir.path().join("package/trace.json");
    for args in [vec![], vec!["--plants"]] {
        let out = std::process::Command::new("python3")
            .arg("-I")
            .arg(&checker)
            .args(&args)
            .arg(&trace)
            .output()
            .expect("python3");
        let text = String::from_utf8_lossy(&out.stdout);
        if args.is_empty() {
            assert!(out.status.success(), "check_trace:\n{text}{}", String::from_utf8_lossy(&out.stderr));
        } else {
            // The mock attestation leaves name no device serial, so the plant
            // "two holders on one device" copies a null and has nothing to
            // catch: the one plant a dry run cannot exercise. Every other
            // plant must be caught.
            let missed: Vec<&str> = text.lines().filter(|l| l.trim_start().starts_with("MISSED")).collect();
            assert!(
                missed.iter().all(|l| l.contains("C18") && l.contains("two holders on one device")),
                "check_trace --plants:\n{text}"
            );
            assert!(text.lines().filter(|l| l.trim_start().starts_with("caught")).count() >= 24, "{text}");
        }
        eprintln!("{}", text.lines().last().unwrap_or(""));
    }
}

// ---- the ruling's constraints, each refused at mint --------------------------------------------------------

fn seed(n: u8) -> [u8; 32] {
    [n; 32]
}

fn custody() -> Option<Custody> {
    Some(Custody {
        hardware_class: "YubiKey_5_FIPS".into(),
        pq_custody: "removable_offline".into(),
        chain: vec![vec![0x30]],
    })
}

fn terms() -> Terms {
    Terms {
        family_key_id: "dry-run-accord".into(),
        t0_ms: 1_800_000_000_123,
        scope: vec!["infra:serve".into(), "infra:attest".into()],
        halt_fuse_secs: 86_400,
        halt_validity_ms: 31_536_000_000,
        seat_validity_ms: 31_536_000_000,
        prior_commitments: BTreeSet::new(),
    }
}

fn xwing(n: u8) -> Vec<u8> {
    ciris_crypto::xwing::XWingSecretKey::from_seed([n; 32]).public_key().as_bytes().to_vec()
}

fn transport() -> Transport {
    Transport {
        app_name: "ciris.federation".into(),
        aspects: vec!["serve".into()],
        reticulum_x25519_pubkey: [7; 32],
        reticulum_ed25519_pubkey: [8; 32],
        transit_xwing_pubkey: xwing(9),
        onion_hop_xwing_pubkey: xwing(10),
    }
}

fn tcp() -> Vec<Hint> {
    vec![Hint::Tcp { host: "seat.example.net".into(), port: 4242 }]
}

struct World {
    a: SoftwareSigner,
    b: SoftwareSigner,
    seat: SoftwareSigner,
    ra: SoftwareSigner,
    rb: SoftwareSigner,
}

fn world() -> World {
    World {
        a: SoftwareSigner::from_seeds(&seed(1), &seed(2), custody()),
        b: SoftwareSigner::from_seeds(&seed(3), &seed(4), custody()),
        seat: SoftwareSigner::from_seeds(&seed(5), &seed(6), None),
        ra: SoftwareSigner::from_seeds(&seed(11), &seed(12), None),
        rb: SoftwareSigner::from_seeds(&seed(13), &seed(14), None),
    }
}

fn holders(w: &World) -> Vec<HolderInput<'_>> {
    use ciris_genesis_ceremony::signer::CeremonySigner as _;
    vec![
        HolderInput { name: "A1".into(), signer: &w.a, recovery_key: w.ra.public_key().clone() },
        HolderInput { name: "B1".into(), signer: &w.b, recovery_key: w.rb.public_key().clone() },
    ]
}

fn seats(w: &World) -> Vec<SeatInput<'_>> {
    vec![SeatInput { name: "canonical-1".into(), signer: &w.seat, transport: transport(), dial_hints: tcp() }]
}

#[test]
fn a_halt_or_voice_under_another_key_seats_nobody() {
    let w = world();
    let mut c = Ceremony::open(terms()).unwrap();
    c.step1_holder_records(&holders(&w)).unwrap();
    c.step2_seats(&seats(&w)).unwrap();
    // A's key rotated beside the open bundle: a fresh key under A's name is no holder.
    let rotated = SoftwareSigner::from_seeds(&seed(21), &seed(22), custody());
    assert!(c.step3_halt(&rotated, [1; 32]).is_err());
    // The seat's key is no holder either.
    assert!(c.step3_halt(&w.seat, [1; 32]).is_err());
    c.step3_halt(&w.a, [1; 32]).unwrap();
    assert!(c.step3_halt(&w.a, [2; 32]).is_err(), "one halt per holder");
    // The bundle waits on every halt.
    assert!(c.step4_voice(&w.a).is_err());
    assert!(c.bundle_payload().is_err());
    assert!(c.step3_halt(&w.b, [1; 32]).is_err(), "two halts share a nonce");
    c.step3_halt(&w.b, [2; 32]).unwrap();
    assert!(c.step4_voice(&rotated).is_err());
    c.step4_voice(&w.a).unwrap();
    c.step4_voice(&w.b).unwrap();
}

#[test]
fn steps_run_in_order() {
    let w = world();
    let mut c = Ceremony::open(terms()).unwrap();
    assert!(c.step2_seats(&seats(&w)).is_err());
    assert!(c.step3_halt(&w.a, [1; 32]).is_err());
    c.step1_holder_records(&holders(&w)).unwrap();
    assert!(c.step1_holder_records(&holders(&w)).is_err());
    assert!(c.step3_halt(&w.a, [1; 32]).is_err(), "halts come after the seats");
}

#[test]
fn a_seat_without_a_tcp_hint_is_refused() {
    let w = world();
    let mut c = Ceremony::open(terms()).unwrap();
    c.step1_holder_records(&holders(&w)).unwrap();
    let mut s = seats(&w);
    s[0].dial_hints = vec![Hint::Udp { host: "seat.example.net".into(), port: 4242 }];
    assert!(c.step2_seats(&s).is_err());
}

#[test]
fn x_wing_keys_that_share_a_half_are_refused() {
    let w = world();
    let mut c = Ceremony::open(terms()).unwrap();
    c.step1_holder_records(&holders(&w)).unwrap();
    let mut s = seats(&w);
    s[0].transport.onion_hop_xwing_pubkey = s[0].transport.transit_xwing_pubkey.clone();
    assert!(c.step2_seats(&s).is_err());
}

#[test]
fn a_spent_or_shared_recovery_commitment_never_returns() {
    use ciris_genesis_ceremony::signer::CeremonySigner as _;
    use ciris_verify_core::edition2::recovery::recovery_commitment;
    let w = world();
    // A commitment an earlier bundle carried.
    let mut t = terms();
    t.prior_commitments.insert(recovery_commitment(core::slice::from_ref(w.ra.public_key())));
    assert!(Ceremony::open(t).unwrap().step1_holder_records(&holders(&w)).is_err());
    // Two holders on one recovery key.
    let mut h = holders(&w);
    h[1].recovery_key = w.ra.public_key().clone();
    assert!(Ceremony::open(terms()).unwrap().step1_holder_records(&h).is_err());
    // A recovery key that is a holder's signing key.
    let mut h = holders(&w);
    h[0].recovery_key = w.b.public_key().clone();
    let mut c = Ceremony::open(terms()).unwrap();
    let r = c.step1_holder_records(&h).and_then(|()| c.step2_seats(&seats(&w)));
    let r = r.and_then(|()| c.step3_halt(&w.a, [1; 32])).and_then(|()| c.step3_halt(&w.b, [2; 32]));
    assert!(r.is_ok());
    assert!(c.bundle_payload().is_err(), "a commitment over a seated signing key");
    // A recovery key that is a seat's key.
    let mut h = holders(&w);
    h[0].recovery_key = w.seat.public_key().clone();
    let mut c = Ceremony::open(terms()).unwrap();
    c.step1_holder_records(&h).unwrap();
    assert!(c.step2_seats(&seats(&w)).is_err());
}

#[test]
fn a_charter_with_an_owner_only_scope_or_no_infra_is_refused() {
    let mut t = terms();
    t.scope.push("infra:network_presence".into());
    assert!(Ceremony::open(t).is_err());
    let mut t = terms();
    t.scope = vec!["infra:serve".into()];
    assert!(Ceremony::open(t).is_err());
    let mut t = terms();
    t.seat_validity_ms = 31_536_000_001;
    assert!(Ceremony::open(t).is_err());
}

#[test]
fn the_seat_binding_is_the_seats_own_occurrence() {
    let dir = tempfile::tempdir().unwrap();
    run(&DryRun::default(), Some(dir.path())).unwrap();
    let b = read(&dir.path().join("package/seat-binding-0.cose"));
    let r = read(&dir.path().join("package/seat-record-0.cose"));
    let Ok(Value::Tag(18, inner)) = cde::decode(&b) else { panic!() };
    let a = inner.as_array().unwrap();
    let prot = cde::decode(a[0].as_bytes().unwrap()).unwrap();
    let p = cde::decode(a[2].as_bytes().unwrap()).unwrap();
    let t = |k: &str| p.get_text(k).and_then(Value::as_text).unwrap().to_owned();
    let sub = prot.get_int(15).unwrap().get_int(2).unwrap().as_text().unwrap().to_owned();
    let iss = prot.get_int(15).unwrap().get_int(1).unwrap().as_text().unwrap().to_owned();
    assert_eq!(t("identity_key_id"), t("author"));
    assert_eq!(t("occurrence_key_id"), t("author"));
    assert_eq!(sub, t("author"));
    assert_eq!(iss, t("author"));
    assert_eq!(t("device_class"), "server");
    // The X-Wing keys at the top level, never inside transport_destination.
    assert_eq!(p.get_text("transit_xwing_pubkey").and_then(Value::as_bytes).unwrap().len(), 1216);
    assert_eq!(p.get_text("onion_hop_xwing_pubkey").and_then(Value::as_bytes).unwrap().len(), 1216);
    let td = p.get_text("transport_destination").unwrap();
    assert!(td.as_map().unwrap().iter().all(|(k, _)| !k.as_text().unwrap().contains("xwing")));
    // It cites its own key record.
    let rid = row_id_of(&r);
    let rr = ciris_verify_core::edition2::row_ref(&rid);
    let refs = p.get_text("refs").unwrap();
    assert_eq!(refs.get_text("head"), Some(&rr));
    assert!(refs.get_text("also").unwrap().get_text("cites").unwrap().as_array().unwrap().contains(&rr));
}
