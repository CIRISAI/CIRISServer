//! **An owner key store written by Verify 23.16 opens unchanged** (0.7.2,
//! CIRISServer#1006).
//!
//! Verify 24 deleted the mint that wrote every owner's keys
//! (`create_federation_identity`), and the server mints them itself now. A home
//! that re-mints, or re-opens, an identity of an earlier release must get the
//! SAME two keys out of the same files: a second ML-DSA-65 half under a live
//! alias signs rows no peer accepts (CIRISVerify#134).
//!
//! `tests/fixtures/owner_key_store_23_16/` is a home's `identity/` directory
//! written by the 0.7.1 server on Verify v23.16.0, for two throwaway
//! identities that own nothing: one `software`, one `platform-sealed` on a
//! machine with no usable TPM. `public.json` is what that mint answered.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use ciris_server::identity::{
    hardware_user_local_signer, mint_user_identity, ActiveAlias, UserIdentityBackend,
};

#[derive(serde::Deserialize)]
struct Written {
    backend: String,
    alias: String,
    key_id: String,
    fedcode: String,
    pubkey_ed25519_base64: String,
    pubkey_ml_dsa_65_base64: String,
}

impl Written {
    fn backend(&self) -> UserIdentityBackend {
        match self.backend.as_str() {
            "software" => UserIdentityBackend::Software,
            "platform-sealed" => UserIdentityBackend::PlatformSealed,
            other => panic!("fixture backend {other}"),
        }
    }
}

fn fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/owner_key_store_23_16")
}

fn written() -> Vec<Written> {
    let text = std::fs::read_to_string(fixture().join("public.json")).expect("public.json");
    serde_json::from_str(&text).expect("public.json parses")
}

/// This process's machine-global key store, away from the real one.
fn global_home() -> &'static Path {
    static HOME: OnceLock<PathBuf> = OnceLock::new();
    HOME.get_or_init(|| {
        let dir = scratch("global");
        std::env::set_var("CIRIS_HOME", &dir);
        dir
    })
}

fn scratch(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("owner-store-{name}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("copy: dir");
    for e in std::fs::read_dir(from).expect("copy: read") {
        let p = e.expect("copy: entry").path();
        let dest = to.join(p.file_name().expect("name"));
        if p.is_dir() {
            copy_dir(&p, &dest);
        } else {
            std::fs::copy(&p, &dest).expect("copy: file");
        }
    }
}

/// Every key file under `root`, by relative path. Compared, never printed.
fn key_files(root: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        for e in std::fs::read_dir(dir).expect("walk") {
            let p = e.expect("entry").path();
            if p.is_dir() {
                walk(root, &p, out);
                continue;
            }
            let name = p.strip_prefix(root).expect("under root").to_string_lossy().replace('\\', "/");
            if [".seed", ".blob", ".key", "_seal"].iter().any(|s| name.ends_with(s)) {
                out.insert(name, std::fs::read(&p).expect("read"));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

/// The same files with the same bytes; a difference names files, not contents.
fn assert_untouched(before: &BTreeMap<String, Vec<u8>>, after: &BTreeMap<String, Vec<u8>>) {
    let names = |m: &BTreeMap<String, Vec<u8>>| m.keys().cloned().collect::<Vec<_>>();
    assert_eq!(names(before), names(after), "key files were added or removed");
    let changed: Vec<&String> =
        before.iter().filter(|(k, v)| after.get(*k) != Some(v)).map(|(k, _)| k).collect();
    assert!(changed.is_empty(), "key files were rewritten: {changed:?}");
}

/// Mint over the stored identity and open its signer; both are the old keys.
async fn opens_as_written(w: &Written, seed_dir: &Path) {
    let m = mint_user_identity(
        w.backend(),
        &w.alias,
        Some("Throwaway Owner"),
        seed_dir.to_path_buf(),
        ActiveAlias::Adopt,
    )
    .await
    .expect("a mint over a stored identity opens it");
    assert_eq!(m.key_id, w.key_id, "{}", w.alias);
    assert_eq!(m.pubkey_ed25519_base64, w.pubkey_ed25519_base64, "{}: Ed25519", w.alias);
    assert_eq!(m.pubkey_ml_dsa_65_base64, w.pubkey_ml_dsa_65_base64, "{}: ML-DSA-65", w.alias);
    assert_eq!(m.fedcode, w.fedcode, "{}: the code people already hold", w.alias);

    let signer = hardware_user_local_signer(w.backend(), &w.alias, seed_dir.to_path_buf())
        .await
        .expect("the owner's signer opens");
    assert_eq!(signer.key_id(), w.key_id, "{}: the signer is the registered identity", w.alias);
}

#[tokio::test]
async fn a_home_written_by_23_16_opens_unchanged() {
    global_home();
    let home = scratch("home");
    copy_dir(&fixture().join("identity"), &home.join("identity"));
    let before = key_files(&home);
    assert!(before.len() >= 6, "the fixture holds both halves of two identities: {}", before.len());
    for w in written() {
        opens_as_written(&w, &home.join("identity/user")).await;
    }
    assert_untouched(&before, &key_files(&home));
}

/// An identity sealed before key stores were per home (CIRISServer#621): the
/// ML-DSA-65 half is in the machine-global store, and is opened from there.
#[tokio::test]
async fn an_identity_sealed_in_the_global_store_is_opened_there() {
    let global = global_home();
    copy_dir(&fixture().join("identity/keys"), &global.join("keys"));
    let home = scratch("legacy");
    copy_dir(&fixture().join("identity/user"), &home.join("identity/user"));
    let (home_before, global_before) = (key_files(&home), key_files(global));
    for w in written() {
        opens_as_written(&w, &home.join("identity/user")).await;
    }
    assert_untouched(&home_before, &key_files(&home));
    assert_untouched(&global_before, &key_files(global));
}

/// A new identity is created in this home's store, and minting again opens it.
#[tokio::test]
async fn a_new_identity_is_created_once() {
    global_home();
    let home = scratch("new");
    let seed_dir = home.join("identity/user");
    let mint = || {
        mint_user_identity(
            UserIdentityBackend::Software,
            "brand-new-owner",
            None,
            seed_dir.clone(),
            ActiveAlias::Adopt,
        )
    };
    let first = mint().await.expect("a fresh mint");
    let files = key_files(&home);
    assert!(
        files.keys().any(|f| f.starts_with("identity/keys/brand-new-owner.")),
        "the ML-DSA-65 half is sealed in this home: {:?}",
        files.keys()
    );
    let again = mint().await.expect("a second mint");
    assert_eq!(
        (first.key_id, first.pubkey_ml_dsa_65_base64),
        (again.key_id, again.pubkey_ml_dsa_65_base64),
        "minting twice is one identity"
    );
    assert_untouched(&files, &key_files(&home));
}

/// A store whose sealed half can't be read is an error, never a new key.
#[tokio::test]
async fn a_damaged_half_is_refused_and_not_replaced() {
    global_home();
    let home = scratch("damaged");
    copy_dir(&fixture().join("identity"), &home.join("identity"));
    let w = &written()[0];
    let blob = home.join(format!("identity/keys/{}.mldsa65.seed.blob", w.alias));
    std::fs::write(&blob, b"not a sealed seed").expect("damage the blob");
    let before = key_files(&home);
    mint_user_identity(
        w.backend(),
        &w.alias,
        None,
        home.join("identity/user"),
        ActiveAlias::Adopt,
    )
    .await
    .expect_err("a half that does not unseal refuses the mint");
    assert_untouched(&before, &key_files(&home));
}
