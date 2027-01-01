//! **Open a sealed key from the tier it actually lives in** — never let a
//! re-open mint (Eric's desktop, 2026-10-08; found 2026-10-16; CIRISServer#783).
//!
//! `ciris-keyring`'s `create_platform_storage` picks the BEST tier available
//! *right now*. When the TPM plugin is usable and `{alias}.tpmplugin_seal` does
//! not exist yet, `PluginTpmSecureBlobStorage::new` mints a fresh TPM master,
//! witnesses that as "the higher-tier mint landed", and archives every
//! software-tier artifact for the alias to `*.superseded-pre-v8` — even when the
//! caller was only RE-OPENING an existing key (`open_existing`, and the open half
//! of `open_or_create`). Nothing is written into the new tier, so the next load is
//! `KeyNotFound` and the identity is stranded: the node stays owned by a key it can
//! no longer wield, every owner act falls to the machine path, and consent grants
//! loop.
//!
//! A key minted under `platform-sealed` on a machine where the TPM was NOT usable
//! degrades to software storage, so this is reachable on any Linux desktop where
//! the plugin becomes loadable later (an installed `ciris_verify` ships
//! `libciris_tpm_plugin.so`; the user is in `tss`).
//!
//! The rule here: **the on-disk evidence decides the tier.** A software master
//! (`{alias}.master.key`) with no plugin seal is opened as software, directly; a
//! plugin seal is opened through the platform factory (it unseals, it does not
//! mint); only an alias with no artifacts at all goes to the factory to MINT.
//! Upstream: the keyring should make re-opens load-only at the storage layer too
//! (filed against CIRISVerify).
//!
//! And the heal: an alias left exactly as the bug leaves it — a plugin seal that
//! holds NO blob, beside a `*.superseded-pre-v8` software pair — is restored. The
//! TPM tier holds nothing, so restoring loses nothing; the orphan seal is renamed
//! aside (`*.orphaned-<unix>`), never deleted, and the restore is logged loudly.

use std::path::{Path, PathBuf};

use ciris_keyring::storage::{SecureBlobStorage, SoftwareSecureBlobStorage};
use ciris_keyring::{
    Ed25519SoftwareSigner, HardwareSigner, KeyringError, MlDsa65SoftwareSigner, PqcSigner,
    SealedEd25519Signer, SealedMlDsa65Signer,
};

/// The keyring's Ed25519 seed id inside an alias's storage (`sealed_ed25519.rs`).
const ED25519_SEED_ID: &str = "ed25519.seed";
/// The keyring's ML-DSA-65 seed id inside an alias's storage (`sealed_mldsa65.rs`).
const MLDSA65_SEED_ID: &str = "mldsa65.seed";
/// What the keyring appends when it archives a superseded artifact.
const SUPERSEDED_SUFFIX: &str = ".superseded-pre-v8";

/// Which tier an alias's key material is in, read from the files alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnDiskTier {
    /// `{alias}.tpmplugin_seal` — the plugin TPM tier.
    TpmPlugin,
    /// `{alias}.master.key` and no plugin seal — the keyring's software tier.
    Software,
    /// No file-tier artifacts for this alias: either nothing exists, or the key
    /// lives in a tier with no files here (Secure Enclave, keychain, Android
    /// Keystore) — the keyring's own open decides.
    Absent,
}

fn seal_path(alias: &str, dir: &Path) -> PathBuf {
    dir.join(format!("{alias}.tpmplugin_seal"))
}

fn software_master(alias: &str, dir: &Path) -> PathBuf {
    dir.join(format!("{alias}.master.key"))
}

/// Read the tier from disk. Never constructs storage, so it can never mint.
///
/// A plugin seal that holds no blob for the alias, beside a live software
/// master, is the SOFTWARE tier: the key is the software one, and the seal is
/// what a probe left. Reading it as the plugin tier would open a TPM key that
/// does not exist and stop the node at start (a node made on software keys,
/// started later where the plugin loads: a 0.7.3 Windows node moving to a
/// release that ships the Windows plugin).
pub fn on_disk_tier(alias: &str, dir: &Path) -> OnDiskTier {
    if seal_path(alias, dir).exists()
        && (plugin_tier_has_blobs(alias, dir) || !software_master(alias, dir).exists())
    {
        OnDiskTier::TpmPlugin
    } else if software_master(alias, dir).exists() {
        OnDiskTier::Software
    } else {
        OnDiskTier::Absent
    }
}

/// Does the plugin tier hold any blob for `alias`?
fn plugin_tier_has_blobs(alias: &str, dir: &Path) -> bool {
    let prefix = format!("{alias}.");
    std::fs::read_dir(dir)
        .map(|it| {
            it.flatten().any(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                n.starts_with(&prefix) && n.ends_with(".tpmp_blob")
            })
        })
        .unwrap_or(false)
}

/// Restore an alias the keyring superseded into an EMPTY plugin tier.
///
/// Acts only when all three hold: a plugin seal exists, the plugin tier holds no
/// blob for the alias, and an archived software master
/// (`{alias}.master.key.superseded-pre-v8`) exists with no live one. Then every
/// `{alias}.*.superseded-pre-v8` whose original name is free is renamed back, and
/// the seal is renamed to `{alias}.tpmplugin_seal.orphaned-<unix>`. Returns the
/// restored paths (empty when nothing was done).
pub fn heal_orphaned_supersession(alias: &str, dir: &Path) -> Vec<PathBuf> {
    let seal = seal_path(alias, dir);
    let archived_master = dir.join(format!("{alias}.master.key{SUPERSEDED_SUFFIX}"));
    if !seal.exists()
        || plugin_tier_has_blobs(alias, dir)
        || !archived_master.exists()
        || software_master(alias, dir).exists()
    {
        return Vec::new();
    }
    let prefix = format!("{alias}.");
    let archived: Vec<PathBuf> = match std::fs::read_dir(dir) {
        Ok(it) => it
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .is_some_and(|n| n.starts_with(&prefix) && n.ends_with(SUPERSEDED_SUFFIX))
            })
            .collect(),
        Err(_) => return Vec::new(),
    };
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let orphan = dir.join(format!("{alias}.tpmplugin_seal.orphaned-{stamp}"));
    if let Err(e) = std::fs::rename(&seal, &orphan) {
        tracing::error!(alias, error = %e, seal = %seal.display(),
            "key heal: could not move the empty TPM seal aside — the superseded key stays archived");
        return Vec::new();
    }
    let mut restored = Vec::new();
    for from in archived {
        let name = from
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let to = dir.join(name.trim_end_matches(SUPERSEDED_SUFFIX));
        if to.exists() {
            continue;
        }
        match std::fs::rename(&from, &to) {
            Ok(()) => restored.push(to),
            Err(e) => tracing::error!(alias, error = %e, from = %from.display(),
                "key heal: could not restore a superseded artifact"),
        }
    }
    tracing::warn!(
        alias,
        restored = ?restored,
        orphaned_seal = %orphan.display(),
        "KEY RESTORED — a re-open had superseded this alias's software key into a TPM tier \
         that holds NO key (keyring re-open mint, tracked: CIRISServer#783). The TPM tier was empty, \
         so the archived key was the only key: it is back under its original name and the \
         empty seal is kept aside. Nothing was deleted."
    );
    restored
}

fn seed32(raw: Vec<u8>, what: &str) -> Result<[u8; 32], KeyringError> {
    raw.as_slice()
        .try_into()
        .map_err(|_| KeyringError::InvalidKey {
            reason: format!("{what} seed is {} bytes, expected 32", raw.len()),
        })
}

fn software_storage(alias: &str, dir: &Path) -> Result<SoftwareSecureBlobStorage, KeyringError> {
    SoftwareSecureBlobStorage::new(alias, dir)
}

/// Re-open an existing Ed25519 key — load-only, from its on-disk tier.
pub fn ed25519_open_existing(
    alias: &str,
    dir: &Path,
) -> Result<Box<dyn HardwareSigner>, KeyringError> {
    heal_orphaned_supersession(alias, dir);
    match on_disk_tier(alias, dir) {
        OnDiskTier::Software => {
            let mut seed = seed32(
                software_storage(alias, dir)?.load(ED25519_SEED_ID)?,
                "Ed25519",
            )?;
            let signer = Ed25519SoftwareSigner::from_bytes(&seed, alias.to_owned());
            seed.iter_mut().for_each(|b| *b = 0);
            Ok(Box::new(signer?))
        }
        // A plugin seal, or a tier with no files here (Secure Enclave / keychain
        // on macOS, Android Keystore): the keyring's own load-only re-open. Only
        // a recognised SOFTWARE key bypasses the factory.
        OnDiskTier::TpmPlugin | OnDiskTier::Absent => {
            Ok(Box::new(SealedEd25519Signer::open_existing(alias, dir)?))
        }
    }
}

/// Open an Ed25519 key, minting in the best tier ONLY when the alias has no
/// artifacts at all (the deliberate first mint).
pub fn ed25519_open_or_create(
    alias: &str,
    dir: &Path,
) -> Result<Box<dyn HardwareSigner>, KeyringError> {
    heal_orphaned_supersession(alias, dir);
    match on_disk_tier(alias, dir) {
        OnDiskTier::Absent => Ok(Box::new(SealedEd25519Signer::open_or_create(
            alias, dir, None,
        )?)),
        // A plugin seal with no Ed25519 key behind it and no software key
        // beside it is not a key: an earlier probe of the alias made the seal
        // before any key existed, and a fresh node then failed at start with
        // "Key not found: ed25519.seed" (CIRISServer#1032). Mint in the plugin
        // tier, which reuses the seal.
        OnDiskTier::TpmPlugin if plugin_seal_holds_no_ed25519(alias, dir) => Ok(Box::new(
            SealedEd25519Signer::open_or_create(alias, dir, None)?,
        )),
        _ => ed25519_open_existing(alias, dir),
    }
}

/// A plugin seal exists for `alias`, but no Ed25519 key blob is sealed under
/// it and no software master or archived one is beside it: nothing to open,
/// so a first mint is right. The plugin tier names the blob
/// `{alias}.ed25519_seed.tpmp_blob` (seen on a real TPM, 2026-12-19); the
/// dotted form is accepted too.
fn plugin_seal_holds_no_ed25519(alias: &str, dir: &Path) -> bool {
    seal_path(alias, dir).exists()
        && !dir.join(format!("{alias}.ed25519_seed.tpmp_blob")).exists()
        && !dir.join(format!("{alias}.{ED25519_SEED_ID}.tpmp_blob")).exists()
        && !software_master(alias, dir).exists()
        && !dir.join(format!("{alias}.master.key{SUPERSEDED_SUFFIX}")).exists()
}

/// Re-open an existing ML-DSA-65 key — load-only, from its on-disk tier.
pub fn mldsa65_open_existing(alias: &str, dir: &Path) -> Result<Box<dyn PqcSigner>, KeyringError> {
    heal_orphaned_supersession(alias, dir);
    match on_disk_tier(alias, dir) {
        OnDiskTier::Software => {
            let mut seed = seed32(
                software_storage(alias, dir)?.load(MLDSA65_SEED_ID)?,
                "ML-DSA-65",
            )?;
            let signer = MlDsa65SoftwareSigner::from_seed_bytes(&seed, alias.to_owned());
            seed.iter_mut().for_each(|b| *b = 0);
            Ok(Box::new(signer?))
        }
        OnDiskTier::TpmPlugin | OnDiskTier::Absent => {
            Ok(Box::new(SealedMlDsa65Signer::open_existing(alias, dir)?))
        }
    }
}

/// Open the ML-DSA-65 key, or mint and seal one when the alias holds none (a
/// deliberate mint only; a re-open uses [`mldsa65_open_existing`]).
///
/// A key already sealed on the software tier is opened from that tier: the
/// keyring's own `open_or_create` would look for it in a TPM tier that has
/// since appeared, find nothing, and mint a second key over a live identity.
pub fn mldsa65_open_or_create(
    alias: &str,
    dir: &Path,
) -> Result<Box<dyn PqcSigner>, KeyringError> {
    heal_orphaned_supersession(alias, dir);
    let sealed_in_software = on_disk_tier(alias, dir) == OnDiskTier::Software
        && dir.join(format!("{alias}.{MLDSA65_SEED_ID}.blob")).exists();
    if sealed_in_software {
        mldsa65_open_existing(alias, dir)
    } else {
        Ok(Box::new(SealedMlDsa65Signer::open_or_create(
            alias, dir, None,
        )?))
    }
}

/// What [`pin_process_tier`] decided for a home.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HomeTier {
    /// Software-tier keys and no live plugin tier: the TPM plugin is made
    /// unselectable for this process so no component can supersede them.
    PinnedSoftware,
    /// A live plugin tier exists (a seal WITH blobs): left alone.
    HasTpmKeys,
    /// No key material: a fresh home — new keys may take the best tier.
    Fresh,
}

/// The sentinel `CIRIS_TPM_PLUGIN` path that makes the keyring's plugin load
/// fail, so `create_platform_storage` never selects the TPM tier.
pub const TPM_PLUGIN_DISABLED: &str = "/nonexistent/ciris-tpm-plugin-disabled:software-tier-home";

fn scan(dir: &Path, depth: usize, found: &mut (bool, bool)) {
    let Ok(it) = std::fs::read_dir(dir) else {
        return;
    };
    for e in it.flatten() {
        let p = e.path();
        if p.is_dir() {
            if depth > 0 {
                scan(&p, depth - 1, found);
            }
            continue;
        }
        let n = e.file_name().to_string_lossy().into_owned();
        if n.ends_with(".master.key") {
            found.0 = true;
        }
        if n.ends_with(".tpmp_blob") {
            found.1 = true;
        }
    }
}

/// **Pin the whole process to the tier this home's keys live in** (#783).
///
/// The keyring's own components — CIRISEdge opening the node key at edge init,
/// persist's keyring signer under `identity/keyring/`, verify-core's identity
/// mint — open sealed keys through `create_platform_storage`, which supersedes a
/// software-tier key the moment the TPM plugin is loadable. The server cannot
/// route THEIR opens through [`ed25519_open_existing`], so it removes the hazard
/// at its source for this process: a home whose keys are all software-tier (a
/// `*.master.key` present, no plugin blob anywhere) gets `CIRIS_TPM_PLUGIN`
/// pointed at [`TPM_PLUGIN_DISABLED`] BEFORE any component opens a key. A fresh
/// home keeps TPM custody for new keys; a home with live TPM keys is untouched.
/// A deliberate software→TPM migration is a separate, explicit act (adopt).
pub fn pin_process_tier(home: &Path) -> HomeTier {
    undo_import_pin_for_another_home(home);
    pin_tier_for(home)
}

/// **A new home's sealed stores lie under the chip where there is one**
/// (CIRISServer#1168; the owner, 2026-12-31: the TPM by default if there is one).
///
/// The keys of a person's device, of their rooms and of the kept sign-ins lie in
/// stores whose root persist seals: under the TPM where it knows a directory for
/// it (`$CIRIS_DATA_DIR/keyring`), else with a root in software, kept in the
/// store itself. An app with an assistant names the directory; a node started
/// with `--home` alone did not, so its home had a software root on a computer
/// with a chip, beside a node key that was under it. The home's first start
/// decides, and what it decided stays.
///
/// So this names `<home>/data` for a home that has no store yet, and again at
/// every later start of a home that has its seal there. A home from before keeps
/// the root it has. What the environment names is left as it is. Linux alone: on
/// a Mac and on Windows nobody has tried it for a node without the app.
pub fn name_sealed_root_dir(data_dir: &Path) {
    let named = std::env::var_os("CIRIS_DATA_DIR").is_some_and(|v| !v.is_empty());
    if cfg!(target_os = "linux") && !named && root_goes_under(data_dir) {
        // SAFETY: as in `pin_tier_for`: the first boot step, before any thread
        // this crate spawns reads the environment.
        unsafe { std::env::set_var("CIRIS_DATA_DIR", data_dir) };
        tracing::info!(dir = %data_dir.join("keyring").display(), "the root of this home's sealed stores is looked for here");
    }
}

/// No store yet, or a root sealed here before.
fn root_goes_under(data_dir: &Path) -> bool {
    let sealed_here = std::fs::read_dir(data_dir.join("keyring"))
        .is_ok_and(|d| d.flatten().any(|e| e.file_name().to_string_lossy().ends_with(".tpmplugin_seal")));
    let db = data_dir.join("ciris_engine.db");
    sealed_here || !(db.exists() || crate::config::store_folder(&db).exists())
}

/// What [`pin_process_tier_at_import`] changed: the home it scanned and the
/// `CIRIS_TPM_PLUGIN` value it replaced. `None` when it changed nothing.
type ImportPin = Option<(std::path::PathBuf, Option<String>)>;
static IMPORT_PIN: std::sync::Mutex<ImportPin> = std::sync::Mutex::new(None);

/// **The served home's pin is the one that counts** (CIRISServer#807). The
/// import-time pin can only guess the home (`CIRIS_HOME`, else `~/ciris`); a
/// node served from a different `--home` must not inherit a software-tier pin
/// made against that guess. When the import pin changed the environment for
/// another home, restore what it replaced before this home decides.
fn undo_import_pin_for_another_home(home: &Path) {
    let mut pin = IMPORT_PIN.lock().unwrap_or_else(|p| p.into_inner());
    let Some((scanned, prior)) = pin.as_ref() else {
        return;
    };
    let same = |a: &Path, b: &Path| match (a.canonicalize(), b.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    };
    if same(scanned, home) {
        return;
    }
    // SAFETY: as in `pin_tier_for` — the first boot step, before any thread
    // this crate spawns reads the environment.
    match prior {
        Some(v) => unsafe { std::env::set_var("CIRIS_TPM_PLUGIN", v) },
        None => unsafe { std::env::remove_var("CIRIS_TPM_PLUGIN") },
    }
    tracing::warn!(
        import_home = %scanned.display(),
        served_home = %home.display(),
        "keyring tier: the import-time pin was made for another home — undone; the served \
         home decides its own tier (history: CIRISServer#807)"
    );
    *pin = None;
}

fn pin_tier_for(home: &Path) -> HomeTier {
    let mut found = (false, false); // (software master, plugin blob)
    for sub in ["identity", "keys"] {
        scan(&home.join(sub), 2, &mut found);
    }
    let tier = match found {
        (_, true) => HomeTier::HasTpmKeys,
        (true, false) => HomeTier::PinnedSoftware,
        (false, false) => HomeTier::Fresh,
    };
    if tier == HomeTier::PinnedSoftware {
        let prior = std::env::var("CIRIS_TPM_PLUGIN").ok();
        if prior.as_deref() != Some(TPM_PLUGIN_DISABLED) {
            // SAFETY: called at process start (module init / the first boot
            // step), before any thread this crate spawns reads the environment.
            unsafe { std::env::set_var("CIRIS_TPM_PLUGIN", TPM_PLUGIN_DISABLED) };
            tracing::warn!(
                home = %home.display(),
                prior = ?prior,
                "keyring tier PINNED to software for this process: this home's keys live in the \
                 software tier and a newly loadable TPM plugin would supersede them on their next \
                 re-open (tracked: CIRISServer#783). The TPM stays unused until an explicit migration."
            );
            eprintln!(
                "ciris_server: keyring tier pinned to software — home {} holds software-tier keys \
                 (tracked: CIRISServer#783)",
                home.display()
            );
        }
    }
    tier
}

/// The embedded entry (PyO3 module init): the agent builds its persist Engine
/// — which opens keys — before any serve call names a home, so pin the home
/// this process will be serving now.
///
/// **Exactly one home is inspected:** `CIRIS_HOME` when it is set, else the
/// agent default `~/ciris`. A set `CIRIS_HOME` is the caller naming its home,
/// so the default is never read then — a harness or test that points
/// `CIRIS_HOME` at a scratch dir does not inherit a tier decision made
/// against the user's real home (CIRISAgent on 0.5.228). Read-only: the scan
/// lists file NAMES under `identity/` and `keys/`; the only effect is
/// `CIRIS_TPM_PLUGIN` in this process's environment.
/// **The store's iOS default** (0.5.246 on every Apple host; narrowed to iOS
/// in 0.5.247). Persist 61.2.2's read-only reader pool could not open a
/// file-backed store on Apple's SQLite ("sqlite open readers: unable to open
/// database file", CIRISPersist#1261). Persist 61.4.0 fixes it: the writer
/// now creates the WAL files before any reader opens, measured on macos-15. So
/// macOS runs the pool again. iOS was never measured (no iOS runner reaches a
/// file-backed store in CI), so it keeps the documented kill switch
/// (`CIRIS_PERSIST_SQLITE_READERS=0`) until it is: reads go through the writer
/// connection, the model persist ran before the pool existed, so the cost is
/// concurrency only, never correctness. An operator's own setting always wins,
/// and every other platform is untouched.
///
/// Called before anything opens a store: in the binary's `main`, at the Python
/// import and at compose.
pub fn apply_apple_store_defaults() {
    #[cfg(target_os = "ios")]
    {
        const READERS_ENV: &str = "CIRIS_PERSIST_SQLITE_READERS";
        if std::env::var_os(READERS_ENV).is_none() {
            // SAFETY: as in `pin_tier_for` — process start, before any thread
            // this crate spawns reads the environment.
            unsafe { std::env::set_var(READERS_ENV, "0") };
            tracing::warn!(
                "store: the SQLite reader pool is OFF on iOS until persist's pool is measured \
                 there (history: CIRISPersist#1261); reads use the writer connection. Set \
                 CIRIS_PERSIST_SQLITE_READERS to override."
            );
        }
    }
}

pub fn pin_process_tier_at_import() {
    if let Some(h) = import_home(std::env::var_os("CIRIS_HOME"), std::env::var_os("HOME")) {
        if h.is_dir() {
            let before = std::env::var("CIRIS_TPM_PLUGIN").ok();
            pin_tier_for(&h);
            if std::env::var("CIRIS_TPM_PLUGIN").ok() != before {
                *IMPORT_PIN.lock().unwrap_or_else(|p| p.into_inner()) = Some((h, before));
            }
        }
    }
}

/// The ONE home [`pin_process_tier_at_import`] inspects.
fn import_home(
    ciris_home: Option<std::ffi::OsString>,
    home: Option<std::ffi::OsString>,
) -> Option<PathBuf> {
    match ciris_home {
        Some(h) if !h.is_empty() => Some(PathBuf::from(h)),
        _ => home.map(|h| PathBuf::from(h).join("ciris")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A new home and one whose root was sealed here are named; a home that has a
    /// store and no seal keeps the root it has.
    #[test]
    fn only_a_new_home_or_a_sealed_one_gets_its_root_under_the_chip() {
        let data = std::env::temp_dir().join(format!("sealed-root-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&data);
        assert!(root_goes_under(&data), "nothing there yet");
        std::fs::create_dir_all(data.join("keyring")).unwrap();
        assert!(root_goes_under(&data), "no store yet");
        // A home that began with the new store has its folder and no file.
        std::fs::create_dir_all(data.join("ciris_engine.db.ceg")).unwrap();
        assert!(!root_goes_under(&data), "a home with a software root, at its second start");
        std::fs::remove_dir(data.join("ciris_engine.db.ceg")).unwrap();
        std::fs::write(data.join("ciris_engine.db"), b"a store").unwrap();
        assert!(!root_goes_under(&data), "a home from before, with a software root");
        std::fs::write(data.join("keyring/ciris-persist-secrets.master.key"), b"software").unwrap();
        assert!(!root_goes_under(&data));
        std::fs::write(data.join("keyring/ciris-persist-secrets.tpmplugin_seal"), b"a seal").unwrap();
        assert!(root_goes_under(&data), "its root is sealed here");
        let _ = std::fs::remove_dir_all(&data);
    }


    #[test]
    fn a_plugin_seal_with_no_key_behind_it_is_not_a_key() {
        let dir = std::env::temp_dir().join(format!("key-tier-1032-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.tpmplugin_seal"), b"seal").unwrap();
        assert!(plugin_seal_holds_no_ed25519("a", &dir), "a seal alone holds no key");
        std::fs::write(dir.join("a.ed25519_seed.tpmp_blob"), b"blob").unwrap();
        assert!(!plugin_seal_holds_no_ed25519("a", &dir), "a sealed Ed25519 blob is a key");
        std::fs::remove_file(dir.join("a.ed25519_seed.tpmp_blob")).unwrap();
        std::fs::write(dir.join("a.master.key"), b"m").unwrap();
        assert!(!plugin_seal_holds_no_ed25519("a", &dir), "a software master beside it is a key");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_empty_seal_beside_a_software_key_reads_as_the_software_tier() {
        let dir = std::env::temp_dir().join(format!("key-tier-sw-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("n.master.key"), b"m").unwrap();
        assert_eq!(on_disk_tier("n", &dir), OnDiskTier::Software);
        std::fs::write(dir.join("n.tpmplugin_seal"), b"seal").unwrap();
        assert_eq!(on_disk_tier("n", &dir), OnDiskTier::Software, "a probe's empty seal does not move a software key");
        std::fs::write(dir.join("n.ed25519_seed.tpmp_blob"), b"blob").unwrap();
        assert_eq!(on_disk_tier("n", &dir), OnDiskTier::TpmPlugin, "a sealed blob is the plugin tier");
        let _ = std::fs::remove_dir_all(&dir);
    }

    use super::import_home;
    use std::path::PathBuf;

    /// A set `CIRIS_HOME` is the only home inspected: the user's default
    /// `~/ciris` is never read then (CIRISAgent on 0.5.228).
    #[test]
    fn a_set_ciris_home_is_the_only_home_inspected() {
        assert_eq!(
            import_home(Some("/scratch/h".into()), Some("/home/u".into())),
            Some(PathBuf::from("/scratch/h"))
        );
        assert_eq!(
            import_home(None, Some("/home/u".into())),
            Some(PathBuf::from("/home/u/ciris"))
        );
        assert_eq!(
            import_home(Some("".into()), Some("/home/u".into())),
            Some(PathBuf::from("/home/u/ciris"))
        );
        assert_eq!(import_home(None, None), None);
    }
}
