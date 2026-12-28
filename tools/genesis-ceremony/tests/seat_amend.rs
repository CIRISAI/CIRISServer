//! A successor that seats two new serve nodes: `amend --add-seat`, then one
//! holder at a time `sign-amend`, then `check-amend`, over the dry run's
//! genesis and (unsigned) over the real 21-Nov package.

use std::path::{Path, PathBuf};
use std::process::Command;

use ciris_crypto::composite::CompositePublicKey;
use ciris_genesis_ceremony::check::store_of;
use ciris_genesis_ceremony::dry_run::{run, DryRun, DryRunOutput};
use ciris_genesis_ceremony::signer::{CeremonySigner, SoftwareSigner};
use ciris_genesis_ceremony::successor;
use ciris_persist::ceremony::{key_record_draft, row_id_of, seat_binding_terms, BindTransport, Hint};
use ciris_verify_core::edition2::genesis::GenesisVerdict;

const DAY_MS: u64 = 86_400_000;

fn xwing(n: u8) -> Vec<u8> {
    ciris_crypto::xwing::XWingSecretKey::from_seed([n; 32]).public_key().as_bytes().to_vec()
}

/// What a node's `seat-drafts` answers (ciris-server `seat_rows`), for a
/// software node key. `scope` is what both rows state as `cohort_scope`.
fn seat_answer(n: u8, host: &str, now: u64, scoped: bool) -> serde_json::Value {
    let s = SoftwareSigner::from_seeds(&[n; 32], &[n.wrapping_add(1); 32], None);
    let key: CompositePublicKey = s.public_key().clone();
    let rec = key_record_draft(&key, &["node"], now, Some(now + 300 * DAY_MS), None).unwrap();
    let rec_id = row_id_of(&rec).unwrap();
    let transport = BindTransport {
        reticulum_x25519_pubkey: vec![n; 32],
        reticulum_ed25519_pubkey: vec![n.wrapping_add(7); 32],
        app_name: "ciris.federation".into(),
        aspects: vec!["serve".into()],
        transit_xwing_pubkey: Some(xwing(n)),
        onion_hop_xwing_pubkey: Some(xwing(n.wrapping_add(100))),
    };
    let mut terms = seat_binding_terms(&key, &rec_id, now, transport, vec![Hint::Tcp { host: host.into(), port: 4242 }]);
    if scoped {
        terms.cohort_scope = Some("federation".into());
    }
    let bind = ciris_persist::federation::edition2::occurrence::bind_draft(&terms, &terms.occurrence_key_id).unwrap();
    let sign = |d: &ciris_persist::ceremony::Draft| hex::encode(d.assemble(s.sign(&d.sig_structure).unwrap()));
    serde_json::json!({
        "seat": s.identity_ref(),
        "record": {"statement": sign(&rec)},
        "binding": {"statement": sign(&bind)},
    })
}

struct World {
    dir: tempfile::TempDir,
    g: DryRunOutput,
    t1: u64,
}

impl World {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let g = run(&DryRun::default(), Some(dir.path())).unwrap();
        let t1 = g.checked.placement.asserted_at + DAY_MS;
        Self { dir, g, t1 }
    }
    fn path(&self, p: &str) -> PathBuf {
        self.dir.path().join(p)
    }
    fn root(&self) -> PathBuf {
        self.path("DRY-RUN-mock-attestation-root.der")
    }
    fn seat_file(&self, name: &str, v: &serde_json::Value) -> PathBuf {
        let p = self.path(name);
        std::fs::write(&p, v.to_string()).unwrap();
        p
    }
    fn tool(&self, cmd: &str, args: &[&str]) -> (bool, String) {
        let o = Command::new(env!("CARGO_BIN_EXE_genesis-ceremony"))
            .arg(cmd)
            .args(["--predecessor", self.path("package").to_str().unwrap(), "--root", self.root().to_str().unwrap()])
            .args(args)
            .output()
            .unwrap();
        (o.status.success(), format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)))
    }
    fn amend(&self, out: &Path, seats: &[&Path]) -> (bool, String) {
        let t1 = self.t1.to_string();
        let mut a = vec!["--out", out.to_str().unwrap(), "--t1-ms", &t1];
        for s in seats {
            a.extend(["--add-seat", s.to_str().unwrap()]);
        }
        self.tool("amend", &a)
    }
}

#[test]
fn two_servers_are_seated_by_two_of_three_holders() {
    let w = World::new();
    let now = w.t1 - 1000;
    let (us, eu) = (seat_answer(21, "us.example.net", now, true), seat_answer(31, "eu.example.net", now, true));
    let (fu, fe) = (w.seat_file("us.json", &us), w.seat_file("eu.json", &eu));
    let out = w.path("v2");
    let (ok, text) = w.amend(&out, &[&fu, &fe]);
    assert!(ok, "{text}");
    for want in [us["seat"].as_str().unwrap(), eu["seat"].as_str().unwrap(), "tcp us.example.net:4242", "tcp eu.example.net:4242", "UNSIGNED"] {
        assert!(text.contains(want), "{want} is not shown: {text}");
    }
    // Never overwritten.
    assert!(!w.amend(&out, &[&fu]).0);

    let roots = store_of(&w.g.mock_root_der);
    let pred = successor::read_predecessor(&w.path("package"), &roots).unwrap();
    let s = successor::open(&out, &pred.placement).unwrap();
    let dir = out.to_str().unwrap();
    assert!(!w.tool("check-amend", &["--amend", dir]).0, "unsigned");

    // A key that is no holder of the trust root in force signs nothing.
    let stranger = SoftwareSigner::from_seeds(&[77; 32], &[78; 32], None);
    assert!(successor::voice(&s, &pred, &stranger, &roots).unwrap_err().contains("no holder"));

    // One of three is short of the count; the second completes it.
    for (i, done) in [(0, false), (1, true)] {
        let signer = &w.g.holder_signers[i];
        let v = successor::voice(&s, &pred, signer, &roots).unwrap();
        std::fs::write(out.join(format!("voice-{i}.cose")), v).unwrap();
        let (ok, text) = w.tool("check-amend", &["--amend", dir]);
        assert_eq!(ok, done, "{text}");
    }
    let body = w.path("import.json");
    let (ok, text) = w.tool("check-amend", &["--amend", dir, "--import-out", body.to_str().unwrap()]);
    assert!(ok && text.contains("VALID: version 2"), "{text}");
    let j: serde_json::Value = serde_json::from_slice(&std::fs::read(&body).unwrap()).unwrap();
    assert_eq!(j["statements"].as_array().unwrap().len(), 6, "two rows a seat, and two voices");

    let (p, _) = successor::check(&out, &pred, &roots).unwrap();
    assert_eq!((p.version, p.prev), (2, Some(pred.placement.object_id)));
    assert_eq!(p.seats.len(), pred.placement.seats.len() + 2);
    let seat = p.seats.iter().find(|x| x.identity_ref == us["seat"].as_str().unwrap()).unwrap();
    assert_eq!(seat.transit_xwing_pubkey.to_vec(), xwing(21));
    assert_eq!(seat.onion_hop_xwing_pubkey.to_vec(), xwing(121));
    assert_eq!(p.holders.len(), pred.placement.holders.len());
}

#[test]
fn a_successor_that_was_changed_is_not_offered_for_signing() {
    let w = World::new();
    let now = w.t1 - 1000;
    let us = w.seat_file("us.json", &seat_answer(21, "us.example.net", now, true));
    let out = w.path("v2");
    let (ok, text) = w.amend(&out, &[&us]);
    assert!(ok, "{text}");
    let roots = store_of(&w.g.mock_root_der);
    let pred = successor::read_predecessor(&w.path("package"), &roots).unwrap();
    successor::open(&out, &pred.placement).unwrap();

    // The seat's rows swapped for another node's: the payload no longer follows from them.
    let other = w.seat_file("x.json", &seat_answer(41, "evil.example.net", now, true));
    let other = successor::read_seat_answer(&other).unwrap();
    std::fs::write(out.join("seat-record-added-0.cose"), &other.record.1).unwrap();
    std::fs::write(out.join("seat-binding-added-0.cose"), &other.binding.1).unwrap();
    assert!(successor::open(&out, &pred.placement).is_err());

    // A binding by another node beside this node's record.
    let mixed = serde_json::json!({
        "record": seat_answer(21, "us.example.net", now, true)["record"],
        "binding": seat_answer(41, "evil.example.net", now, true)["binding"],
    });
    assert!(successor::read_seat_answer(&w.seat_file("mixed.json", &mixed)).is_err());
    // Rows with no placement of their own: only a first bundle may name them.
    let err = successor::read_seat_answer(&w.seat_file("bare.json", &seat_answer(21, "us.example.net", now, false))).err().unwrap();
    assert!(err.contains("cohort_scope"), "{err}");
}

/// The real genesis: the two-seat successor is built over it, and no software
/// key can sign it. Reads the record only.
#[test]
fn the_21_nov_genesis_takes_two_more_seats() {
    let dir = std::env::var("CIRIS_GENESIS_RECORD").map(PathBuf::from).unwrap_or_else(|_| {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../CIRISConstitution/genesis/humanity-accord-v1/package")
    });
    if !dir.join("terms.json").exists() {
        eprintln!("SKIP: no 21-Nov record");
        return;
    }
    let roots = ciris_verify_core::trust_anchor_store::baked::default_store();
    let pred = successor::read_predecessor(&dir, &roots).unwrap();
    let now = pred.placement.asserted_at + 30 * DAY_MS;
    let tmp = tempfile::tempdir().unwrap();
    let seats: Vec<_> = [(21u8, "us.example.net"), (31, "eu.example.net")]
        .iter()
        .map(|(n, h)| {
            let f = tmp.path().join(format!("{n}.json"));
            std::fs::write(&f, seat_answer(*n, h, now, true).to_string()).unwrap();
            successor::read_seat_answer(&f).unwrap()
        })
        .collect();
    let out = tmp.path().join("v2");
    successor::write(&out, &pred.placement, &[], &seats, now + 1).unwrap();
    let s = successor::open(&out, &pred.placement).unwrap();
    let fake = SoftwareSigner::from_seeds(&[1; 32], &[2; 32], None);
    assert!(successor::voice(&s, &pred, &fake, &roots).is_err());
    let v = successor::verdict(&s, &pred, &[ciris_genesis_ceremony::amend::sign_payload(&pred.placement.family_key_id, &s.payload, &[&fake]).unwrap().remove(0)], &roots);
    assert!(!matches!(v, Ok(GenesisVerdict::Valid(_))));
}
