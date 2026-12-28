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
