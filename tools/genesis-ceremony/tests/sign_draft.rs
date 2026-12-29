//! **The pipeline-grant rehearsal** (2026-12-14 ceremony): two accord
//! holders sign one `pipeline_grant` row through the `genesis-ceremony`
//! binary, one at a time, and a node on persist's test genesis admits both
//! voices and reads the grant in force.
//!
//! The holders are persist's test-genesis holders (`test_key(1)`,
//! `test_key(2)`: ML-DSA-65 seed `[s; 32]`, Ed25519 seed `[s + 100; 32]`),
//! written as seed files and signed with `--ed25519-seed / --mldsa-secret`:
//! the same draft, sign, verify and write path a holder's YubiKey takes, with
//! the software key in place of the token. The PKCS#11 path itself
//! (`TokenSigner`) needs a token and is not exercised here.
//!
//! The recipe is ciris-server's `tests/registry_builds.rs::grant_pipeline`:
//! key records, the owner binding of the pipeline key (owner + pipeline
//! voices), the grant (holders 1 and 2 of 3), the owner's acceptance.

use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;

use ciris_crypto::composite::CompositeSigningKey;
use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::produce::{further_voice, pipeline_grant, BindingScope, Pen};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::fixture_genesis::{identity_ref_of, kid_of};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::edition2::{identity_ref, thumbprint};
use ed25519_dalek::SigningKey;

const PROJECT: &str = "ciris-verify";

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_genesis-ceremony")
}

fn signer(seed: u8) -> Arc<LocalSigner> {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "sign-draft").unwrap();
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("sign-draft-{seed}"),
        Some(Arc::new(mldsa)),
        Some("sign-draft".into()),
    ))
}

fn sign_with(key: &CompositeSigningKey, d: &Draft) -> Vec<u8> {
    d.assemble(key.sign(&d.sig_structure).expect("the key signs"))
}

fn now_ms() -> u64 {
    u64::try_from(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis()).unwrap()
}

/// Holder `s`'s seed files: the Ed25519 seed raw, the ML-DSA-65 seed raw or,
/// with `hex`, as the 11-21 genesis sticks hold it (64 hex characters).
fn holder_seeds(dir: &Path, s: u8, hex: bool) -> (String, String) {
    let ed = dir.join(format!("h{s}-ed25519.seed"));
    let ml = dir.join(format!("h{s}-mldsa65.seed"));
    std::fs::write(&ed, [s.wrapping_add(100); 32]).unwrap();
    if hex {
        std::fs::write(&ml, format!("{}\n", hex::encode([s; 32]))).unwrap();
    } else {
        std::fs::write(&ml, [s; 32]).unwrap();
    }
    (ed.display().to_string(), ml.display().to_string())
}

/// Run the binary with `args`, `stdin` piped in; (success, stderr).
fn run(args: &[&str], stdin: &str) -> (bool, String) {
    use std::io::Write;
    let mut child = Command::new(bin())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the binary runs");
    child.stdin.take().unwrap().write_all(stdin.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    (out.status.success(), String::from_utf8_lossy(&out.stderr).into_owned())
}

fn sign_as(dir: &Path, s: u8, draft: &Path, out: &Path, extra: &[&str], stdin: &str) -> (bool, String) {
    let (ed, ml) = holder_seeds(dir, s, s % 2 == 0);
    let mut args = vec![
        "sign-draft",
        "--draft",
        draft.to_str().unwrap(),
        "--out",
        out.to_str().unwrap(),
        "--ed25519-seed",
        &ed,
        "--mldsa-secret",
        &ml,
    ];
    args.extend_from_slice(extra);
    run(&args, stdin)
}

fn write_draft(path: &Path, d: &Draft) {
    std::fs::write(path, serde_json::to_string_pretty(&d.to_json()).unwrap()).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_holders_sign_a_pipeline_grant_through_the_binary_and_the_node_seats_it() {
    std::env::set_var("CIRIS_TESTING_MODE", "true");
    ciris_persist::federation::edition2::genesis::add_test_attestation_root(
        ciris_persist::federation::edition2::fixture_genesis::mock_attestation_root_der(),
    );
    let dir = tempfile::tempdir().unwrap();
    let p = |n: &str| dir.path().join(n);
    let node = Arc::new(Engine::with_signer_test_genesis(signer(0xD1), "sqlite::memory:").await.expect("a node"));
    node.register_self_federation_key("node", None, None).await.expect("the node's key record");
    let base = now_ms() - 10_000;

    // The pipeline's key: two fresh software seeds.
    let mut ps = [[0u8; 32]; 2];
    for s in &mut ps {
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, s);
    }
    let pipeline = CompositeSigningKey::from_seeds(&ps[0], &ps[1]);
    let pkid = thumbprint(pipeline.public_key());
    let pipeline_pen = Pen { kid: pkid, iss: identity_ref(&pkid) };

    // Key records and the owner binding (owner + pipeline voices).
    let owner_signer = signer(0xB2);
    let owner = Engine::with_signer_pre_genesis(owner_signer.clone(), "sqlite::memory:").await.expect("owner");
    let (okid, oiss) = signer_identity(&owner_signer).await.expect("owner identity");
    let okey = composite_public_key(&owner_signer).await.expect("owner key");
    let orec = owner.sign_draft(&key_record_draft(&okey, &["user"], 0, None, None).unwrap()).await.unwrap();
    node.put_edition2_statement(&orec, None).await.expect("owner record");
    let prec = key_record_draft(pipeline.public_key(), &["node"], base, None, None).unwrap();
    node.put_edition2_statement(&sign_with(&pipeline, &prec), None).await.expect("pipeline record");
    let bdraft = node
        .owner_binding_draft(
            &pipeline_pen.iss,
            &["infra:attest".to_owned()],
            &oiss,
            &hex::encode(okid),
            &BindingScope::Federation,
            None,
            base + 1_000,
        )
        .await
        .expect("binding draft");
    let bsigned = owner.sign_draft(&bdraft).await.unwrap();
    node.submit_owner_binding(&bsigned).await.expect("binding submitted");
    let second = node
        .submit_voice(&sign_with(&pipeline, &further_voice(&bsigned, &pipeline_pen).unwrap()))
        .await
        .expect("pipeline voice");
    assert!(second.is_seated(), "{second:?}");

    // The grant draft, for holder 1, as persist's producer makes it.
    let bundle = node.genesis_in_force().await.expect("genesis").head.expect("a head").object_id;
    let g = pipeline_grant(
        &Pen { kid: kid_of(1), iss: identity_ref_of(1) },
        &pipeline_pen.iss,
        &["infra:attest"],
        &[PROJECT],
        &bundle,
        base,
    )
    .expect("the grant draft");
    write_draft(&p("grant.json"), &g);

    // Refusals first: each leaves no statement behind.
    // (a) the wrong holder's key for this draft: refused before signing.
    let (ok, err) = sign_as(dir.path(), 2, &p("grant.json"), &p("wrong.statement"), &["--yes"], "");
    assert!(!ok && err.contains("nothing signed") && !p("wrong.statement").exists(), "{err}");
    // (b) anything but "yes" typed: nothing signed.
    let (ok, err) = sign_as(dir.path(), 1, &p("grant.json"), &p("no.statement"), &[], "y\n");
    assert!(!ok && err.contains("not confirmed") && !p("no.statement").exists(), "{err}");
    // (c) a sig_structure that is not the shown payload's: refused.
    let mut forged = g.clone();
    forged.sig_structure = ciris_verify_core::edition2::sig_structure(&g.protected, b"\xa0");
    write_draft(&p("forged.json"), &forged);
    let (ok, err) = sign_as(dir.path(), 1, &p("forged.json"), &p("forged.statement"), &["--yes"], "");
    assert!(!ok && err.contains("sig_structure") && !p("forged.statement").exists(), "{err}");

    // Holder 1 signs, typing yes; the summary shows what the grant says.
    let (ok, err) = sign_as(dir.path(), 1, &p("grant.json"), &p("g1.statement"), &[], "yes\n");
    assert!(ok, "holder 1: {err}");
    eprintln!("--- what holder 1 saw ---\n{err}---");
    for shown in ["delegates_to", "infra:attest", PROJECT, &pipeline_pen.iss, &hex::encode(bundle), "UTC", &identity_ref_of(1)] {
        assert!(err.contains(shown), "the summary names {shown}: {err}");
    }
    assert!(!err.contains(&hex::encode([1u8; 32])) && !err.contains(&hex::encode([101u8; 32])), "no seed is printed");
    // A statement is never overwritten.
    let (ok, _) = sign_as(dir.path(), 1, &p("grant.json"), &p("g1.statement"), &["--yes"], "");
    assert!(!ok);

    // The further voice for holder 2, then holder 2 signs (ML-DSA seed as hex).
    let (ok, err) = run(
        &[
            "voice-draft",
            "--statement",
            p("g1.statement").to_str().unwrap(),
            "--voicer",
            &identity_ref_of(2),
            "--out",
            p("voice2.json").to_str().unwrap(),
        ],
        "",
    );
    assert!(ok, "voice-draft: {err}");
    let (ok, err) = sign_as(dir.path(), 2, &p("voice2.json"), &p("g2.statement"), &["--yes"], "");
    assert!(ok, "holder 2: {err}");

    // The node admits both voices, one row.
    let g1 = hex::decode(std::fs::read_to_string(p("g1.statement")).unwrap()).expect("the statement file is hex");
    let g2 = hex::decode(std::fs::read_to_string(p("g2.statement")).unwrap()).expect("the statement file is hex");
    assert_eq!(RowId::of_statement(&g1).unwrap(), RowId::of_statement(&g2).unwrap(), "two voices of one row");
    for st in [&g1, &g2] {
        node.put_edition2_statement(st, None).await.expect("a holder's voice is admitted");
    }
    let grant = RowId::of_statement(&g1).unwrap();

    // The owner's acceptance, then the grant confers infra:attest for the project.
    let acc = node.grant_acceptance_draft(&oiss, &hex::encode(okid), &grant.hex()).await.expect("acceptance draft");
    node.submit_voice(&owner.sign_draft(&acc).await.unwrap()).await.expect("acceptance admitted");
    let reading = node
        .root_grant_confers(&grant.hex(), "infra:attest", Some(PROJECT))
        .await
        .expect("the grant confers infra:attest on the pipeline for the project");
    assert_eq!(reading.in_force, Ok(()), "{reading:?}");
    assert_eq!(reading.projects, vec![PROJECT.to_owned()]);
}

/// Holder `s`'s key exactly as `holder_seeds` writes it for the binary.
fn holder_key(s: u8) -> CompositeSigningKey {
    CompositeSigningKey::from_seeds(&[s; 32], &[s.wrapping_add(100); 32])
}

/// **What is signed for every form the tool took before 0.7.7 is byte for
/// byte what it was** (CIRISServer#1045: no change to what a signing tool
/// signs). Signing is deterministic, and before this release the tool signed
/// a row draft as `Draft::assemble(key.sign(sig_structure))`; so the binary's
/// statement is compared with exactly that, for each existing form (a key
/// record, a pipeline grant, a further voice), and the route-answer wrapper
/// gives the same bytes as the bare draft.
#[test]
fn every_existing_form_signs_the_same_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let p = |n: &str| dir.path().join(n);
    let base = now_ms() - 10_000;
    let h1 = holder_key(1);
    let record = key_record_draft(h1.public_key(), &["user"], base, None, None).unwrap();
    let grant = pipeline_grant(
        &Pen { kid: kid_of(1), iss: identity_ref_of(1) },
        &identity_ref(&thumbprint(holder_key(7).public_key())),
        &["infra:attest"],
        &[PROJECT],
        &[3u8; 32],
        base,
    )
    .unwrap();
    let g1 = sign_with(&h1, &grant);
    let voice = further_voice(&g1, &Pen { kid: kid_of(2), iss: identity_ref_of(2) }).unwrap();
    for (name, holder, d) in [("record", 1u8, &record), ("grant", 1, &grant), ("voice", 2, &voice)] {
        let expected = sign_with(&holder_key(holder), d);
        write_draft(&p(&format!("{name}.json")), d);
        let (ok, err) = sign_as(dir.path(), holder, &p(&format!("{name}.json")), &p(&format!("{name}.statement")), &["--yes"], "");
        assert!(ok, "{name}: {err}");
        let got = hex::decode(std::fs::read_to_string(p(&format!("{name}.statement"))).unwrap()).unwrap();
        assert_eq!(got, expected, "{name}: the statement is the one the tool signed before");
        // The same draft inside a node's answer.
        let wrapped = serde_json::json!({ "draft": d.to_json(), "bundle": "00".repeat(32), "plan_digest": "ff" });
        std::fs::write(p(&format!("{name}.wrapped.json")), wrapped.to_string()).unwrap();
        let (ok, err) = sign_as(dir.path(), holder, &p(&format!("{name}.wrapped.json")), &p(&format!("{name}.wrapped.statement")), &["--yes"], "");
        assert!(ok, "{name} wrapped: {err}");
        let got = hex::decode(std::fs::read_to_string(p(&format!("{name}.wrapped.statement"))).unwrap()).unwrap();
        assert_eq!(got, expected, "{name}: the wrapper changes nothing signed");
    }
}

/// **The rehearsal of a later trust root's voices through the binary**
/// (CIRISServer#1052, #1045; software seeds the only difference from a
/// token): a node on persist's test genesis; a new seat's two rows; the
/// successor that seats it; each holder's voice drafted exactly as the
/// node's `POST /v1/accord/canonical/voice-draft` drafts it and answered in
/// its shape (with `predecessor`); `sign-draft` shows the successor's digest,
/// the predecessor and the seat added before anything is signed, and signs;
/// one voice holds the successor short, the second puts it in force. A
/// predecessor that is not the payload's, and another holder's seeds, are
/// refused with nothing written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_holder_signs_a_later_trust_root_from_the_nodes_voice_draft_and_the_node_imports_it() {
    use ciris_persist::ceremony::{
        bundle_object_id, bundle_payload, later_seat_binding_draft, later_seat_key_record_draft, row_id_of, BindTransport,
        BundleTerms, CharterSuites, Hint,
    };
    use ciris_persist::federation::edition2::genesis;
    std::env::set_var("CIRIS_TESTING_MODE", "true");
    genesis::add_test_attestation_root(ciris_persist::federation::edition2::fixture_genesis::mock_attestation_root_der());
    let dir = tempfile::tempdir().unwrap();
    let p = |n: &str| dir.path().join(n);
    let node = Arc::new(Engine::with_signer_test_genesis(signer(0xD1), "sqlite::memory:").await.expect("a node"));
    let head = node.genesis_in_force().await.unwrap().head.expect("a head");
    let now = now_ms();

    // The new seat's rows, signed by its own key.
    let seat = CompositeSigningKey::from_seeds(&[0xC2; 32], &[0xC3; 32]);
    let rec_d = later_seat_key_record_draft(seat.public_key(), now, Some(now + 300 * 24 * 3600 * 1000)).unwrap();
    let rec_id = row_id_of(&rec_d).unwrap();
    let bytes = |n: usize, k: u8| (0..n).map(|i| (i as u8).wrapping_mul(31).wrapping_add(k)).collect::<Vec<u8>>();
    let transport = BindTransport {
        reticulum_x25519_pubkey: bytes(32, 9),
        reticulum_ed25519_pubkey: bytes(32, 10),
        app_name: "ciris".into(),
        aspects: vec!["node".into()],
        transit_xwing_pubkey: Some(bytes(1216, 11)),
        onion_hop_xwing_pubkey: Some(bytes(1216, 12)),
    };
    let bind_d = later_seat_binding_draft(seat.public_key(), &rec_id, now, transport, vec![Hint::Tcp { host: "seat.example.org".into(), port: 4242 }]).unwrap();
    let bind_id = row_id_of(&bind_d).unwrap();
    let rows = vec![sign_with(&seat, &rec_d), sign_with(&seat, &bind_d)];
    let seat_ref = identity_ref(&thumbprint(seat.public_key()));

    // The successor, as the node's `successor_terms` builds it.
    let c = &head.charter;
    let mut cites: Vec<[u8; 32]> = head.holders.iter().map(|h| h.record).collect();
    for s in &head.seats {
        cites.push(s.record);
        cites.push(s.binding);
    }
    cites.extend([rec_id, bind_id]);
    cites.sort_unstable();
    cites.dedup();
    let mut serve_nodes: Vec<String> = head.seats.iter().map(|s| s.identity_ref.clone()).collect();
    serve_nodes.push(seat_ref.clone());
    let terms = BundleTerms {
        version: u64::from(head.version) + 1,
        prev: Some(head.object_id),
        further_prev: Vec::new(),
        asserted_at_ms: now.max(head.asserted_at + 1),
        family_key_id: head.family_key_id.clone(),
        holders: head.holders.iter().map(|h| h.identity_ref.clone()).collect(),
        serve_nodes,
        cites,
        recovery_commitments: c.recovery_commitments.iter().map(|(k, v)| (k.clone(), *v)).collect(),
        scope: c.scope.clone(),
        halt_fuse_secs: c.halt_fuse_secs,
        suites: c.suites.as_ref().map(CharterSuites::of_charter).transpose().unwrap(),
    };
    let oid = bundle_object_id(&terms);
    let payload = bundle_payload(&terms);
    let answer = |n: u8, pred: [u8; 32]| {
        let h = head.holders.iter().find(|h| h.identity_ref == identity_ref_of(n)).expect("a holder of the test genesis");
        let d = genesis::bundle_voice_draft(&h.kid, &h.identity_ref, &payload, terms.asserted_at_ms);
        serde_json::json!({
            "draft": d.to_json(),
            "object_id": hex::encode(oid),
            "holder": h.identity_ref,
            "predecessor": {
                "object_id": hex::encode(pred),
                "version": head.version,
                "serve_nodes": head.seats.iter().map(|s| s.identity_ref.clone()).collect::<Vec<_>>(),
            },
        })
    };

    // A predecessor the payload does not extend: refused, nothing written.
    std::fs::write(p("bad-pred.json"), answer(1, [0xEE; 32]).to_string()).unwrap();
    let (ok, err) = sign_as(dir.path(), 1, &p("bad-pred.json"), &p("bad-pred.statement"), &["--yes"], "");
    assert!(!ok && err.contains("nothing signed") && !p("bad-pred.statement").exists(), "{err}");
    // Another holder's seeds: refused, nothing written.
    std::fs::write(p("v1.json"), answer(1, head.object_id).to_string()).unwrap();
    let (ok, err) = sign_as(dir.path(), 2, &p("v1.json"), &p("wrong.statement"), &["--yes"], "");
    assert!(!ok && err.contains("nothing signed") && !p("wrong.statement").exists(), "{err}");

    // Holder 1 reads what it signs, types yes, signs.
    let (ok, err) = sign_as(dir.path(), 1, &p("v1.json"), &p("v1.statement"), &[], "yes\n");
    assert!(ok, "holder 1: {err}");
    eprintln!("--- what holder 1 saw ---\n{err}---");
    for shown in [hex::encode(oid), hex::encode(head.object_id), seat_ref.clone(), "seats ADDED".to_owned(), "seats DROPPED".to_owned()] {
        assert!(err.contains(&shown), "the summary names {shown}: {err}");
    }
    assert!(!err.contains(&hex::encode([1u8; 32])) && !err.contains(&hex::encode([101u8; 32])), "no seed is printed");
    let v1 = hex::decode(std::fs::read_to_string(p("v1.statement")).unwrap()).unwrap();

    // One voice: held short, not in force.
    let dir_ = node.federation_directory();
    let _ = genesis::put_genesis_bundle(dir_.as_ref(), &[rows.clone(), vec![v1]].concat(), None).await;
    assert_eq!(node.genesis_in_force().await.unwrap().head.map(|h| h.object_id), Some(head.object_id), "short of its count");
    let held = node.held_successors().await.unwrap();
    assert!(held.iter().any(|h| h.object.0 == oid), "held short: {held:?}");

    // Holder 2: the count is met and the node imports it.
    std::fs::write(p("v2.json"), answer(2, head.object_id).to_string()).unwrap();
    let (ok, err) = sign_as(dir.path(), 2, &p("v2.json"), &p("v2.statement"), &["--yes"], "");
    assert!(ok, "holder 2: {err}");
    let v2 = hex::decode(std::fs::read_to_string(p("v2.statement")).unwrap()).unwrap();
    genesis::put_genesis_bundle(dir_.as_ref(), &[rows, vec![v2]].concat(), None).await.expect("the successor is admitted");
    let new_head = node.genesis_in_force().await.unwrap().head.expect("one head");
    assert_eq!(new_head.object_id, oid);
    assert!(new_head.seats.iter().any(|s| s.identity_ref == seat_ref), "the new seat is seated");
}
