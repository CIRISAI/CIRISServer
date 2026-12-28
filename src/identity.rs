//! **Mint a hardware-rooted USER federation identity via ciris-server** — the
//! founder's goal: `ciris-server identity create --backend pkcs11` mints a
//! YubiKey-backed federation USER identity (CIRISServer#21, CIRISVerify#80).
//!
//! ## What this is
//!
//! A federation USER identity is a **hybrid, hardware-rooted** keypair: an
//! Ed25519 classical half (the human's *signing* key — custodied by a YubiKey
//! PIV slot, a TPM/SE-sealed key, or — for CI/dev — a software seed) plus an
//! ML-DSA-65 post-quantum half whose seed is **sealed at rest** by the platform
//! secure storage. It is a DISTINCT namespace from the node steward key (the
//! `Engine`'s `LocalSigner`): the whole point is that the responsible human's
//! owner-binding signature is custodied by the human's own hardware, never
//! co-resident with the node key.
//!
//! ## How it maps to verify v6.0.0
//!
//! - [`ciris_keyring::user_identity::get_user_identity_signer`] opens the
//!   Ed25519 *signing* half for the chosen [`SigningBackend`]
//!   (`PlatformSealed` / `Pkcs11` / `Software`) → a `Box<dyn HardwareSigner>`.
//! - [`ciris_verify_core::federation_identity::create_federation_identity`] does
//!   the backend-independent rest: derives the federation `key_id`, attaches the
//!   sealed ML-DSA-65 half **internally** (`get_platform_sealed_mldsa65_signer`),
//!   emits the self-signed genesis [`SignedCegObject`] to the CEG outbox, and
//!   returns the shareable **fedcode** (`CIRIS-V3-…` — it carries the ML-DSA-65 commitment, [`ciris_verify_core::fedcode`],
//!   [`FedKind::User`](ciris_verify_core::fedcode::FedKind::User)).
//!
//! ## The YubiKey (PKCS#11) backend — gated + flagged
//!
//! The `pkcs11` cargo feature on `ciris-server` turns on `ciris-keyring`'s own
//! `pkcs11` feature (Linux operator hardware). It is **ON by default**
//! (`Cargo.toml` `default = ["pkcs11"]`), deliberately: the published wheel and
//! the `ciris-server` binary carry the hardware fed-ID and accord-custody paths
//! out of the box, with no special build. Build with `--no-default-features`
//! and `cryptoki` is never linked and the `Pkcs11` backend honestly returns
//! [`KeyringError::NotSupported`]. (This paragraph said "OFF by default" long
//! after the feature moved into the default set — the same stale-prose shape as
//! the `accord_custody` comments corrected in 97ca867e. Read `Cargo.toml`, not
//! this sentence, and fix this sentence when it disagrees.) The empty-slot
//! provisioning flow (`provision_piv_via_ykman`, default PIV slot `9c`,
//! touch/pin policy) mirrors the `ciris-verify identity create` CLI but is
//! driven here as a ciris-server operation.
//!
//! ## Wiring the minted identity as the claim-remote signer
//!
//! Once minted, the same hardware signer is composed into a persist
//! [`LocalSigner`](ciris_persist::prelude::LocalSigner) via
//! `LocalSigner::from_hardware_parts` (Ed25519 stays hardware-custodied; the
//! ML-DSA-65 half is the sealed PQC signer). `compose::user_identity_signer`
//! prefers this hardware-backed user identity, so `POST /v1/setup/claim-remote`
//! signs the `delegates_to(user → node, infra:*)` owner-binding with the user's
//! YubiKey-custodied key.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use ciris_keyring::user_identity::{get_user_identity_signer, SigningBackend, UserIdentityConfig};
use ciris_keyring::{HardwareSigner, PqcSigner};
use crate::gone::verify::fedcode;
use crate::gone::verify::federation_identity::{create_federation_identity_in, preflight_keys_dir};

/// The default PIV slot an empty YubiKey is provisioned into — `9c` (Digital
/// Signature). ykcs11 maps `9c` to the label "Private key for Digital
/// Signature". Matches the `ciris-verify` CLI default.
pub const DEFAULT_PIV_SLOT: &str = "9c";

/// The OS-appropriate ykcs11 module path (Yubico PIV) used when none is supplied.
///
/// A holder's YubiKey cosign opens the token through Yubico's `libykcs11` shared
/// object, whose install location differs per OS (and, on macOS, per CPU). The
/// node used to hardcode the Debian/Ubuntu Linux path, so a macOS or Windows
/// holder's cosign failed at `dlopen` with a Linux `.so` path that doesn't exist
/// on their box. This resolver returns the **first existing** known path for the
/// target OS; if none exist it returns the canonical per-OS default so the eventual
/// error message still names a real, expected path (not a Linux path on macOS).
///
/// A caller-supplied `module_path` (request field) always takes precedence — this
/// is only the no-field-set default.
pub fn default_ykcs11_module() -> PathBuf {
    let candidates: &[&str] = if cfg!(target_os = "macos") {
        // Apple Silicon Homebrew first, then Intel Homebrew.
        &[
            "/opt/homebrew/lib/libykcs11.dylib",
            "/usr/local/lib/libykcs11.dylib",
        ]
    } else if cfg!(target_os = "windows") {
        &[
            r"C:\Program Files\Yubico\Yubico PIV Tool\bin\libykcs11.dll",
            // Bare name → resolved via the DLL search path (PATH).
            "libykcs11.dll",
        ]
    } else {
        // Linux / other Unix: Debian/Ubuntu multiarch first, then common prefixes.
        &[
            "/usr/lib/x86_64-linux-gnu/libykcs11.so",
            "/usr/lib/libykcs11.so",
            "/usr/local/lib/libykcs11.so",
        ]
    };

    for candidate in candidates {
        let path = Path::new(candidate);
        if path.exists() {
            return path.to_path_buf();
        }
    }

    // No install found — fall back to the canonical per-OS default (first entry)
    // so the downstream `dlopen` error names a real, expected path for this OS.
    PathBuf::from(candidates[0])
}

/// Which custody backend the user-identity signing key is minted from. The
/// operator-facing selector behind `--backend` / the endpoint's `backend` field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserIdentityBackend {
    /// **YubiKey** over PKCS#11 (operator hardware; Linux). Gated behind the
    /// `ciris-server` `pkcs11` cargo feature → `ciris-keyring/pkcs11`. The
    /// private key never leaves the token (`C_Sign` runs on-device).
    Pkcs11(Pkcs11Options),
    /// TPM 2.0 / Secure-Enclave-sealed Ed25519 (encrypted software fallback).
    /// Testable on any box.
    PlatformSealed,
    /// Software seed — explicit dev/CI custody (NO hardware guarantee).
    Software,
}

impl UserIdentityBackend {
    /// The honest hardware tier label for logs / the response.
    pub fn label(&self) -> &'static str {
        match self {
            UserIdentityBackend::Pkcs11(_) => "pkcs11-yubikey",
            UserIdentityBackend::PlatformSealed => "platform-sealed",
            UserIdentityBackend::Software => "software",
        }
    }
}

/// Map a custody-backend marker label (written by [`write_user_backend_marker`])
/// back to a [`UserIdentityBackend`] for RE-OPENING an existing user identity.
/// YubiKey re-opens with `provision: false` (the key already exists on the token;
/// reclaiming reads it, never generates). Unknown labels default to the secure
/// platform-sealed backend.
pub(crate) fn user_backend_from_label(label: &str) -> UserIdentityBackend {
    match label {
        "software" => UserIdentityBackend::Software,
        "pkcs11-yubikey" | "pkcs11" | "yubikey" => UserIdentityBackend::Pkcs11(Pkcs11Options {
            provision: false,
            ..Pkcs11Options::default()
        }),
        _ => UserIdentityBackend::PlatformSealed,
    }
}

/// PKCS#11 / PIV options for the YubiKey backend (data only — always parseable;
/// the *signer* is `pkcs11`-feature-gated in `ciris-keyring`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pkcs11Options {
    /// Path to the token's PKCS#11 module (`libykcs11.so` for Yubico PIV).
    pub module_path: PathBuf,
    /// The token user PIN (PIV PIN). `None` → operator is prompted out of band.
    pub user_pin: Option<String>,
    /// `CKA_LABEL` of the Ed25519 signing key (the PIV slot's label). Defaults to
    /// the ykcs11 label for the chosen PIV slot.
    pub key_label: Option<String>,
    /// Token slot index (default 0).
    pub slot_index: usize,
    /// The PIV slot to provision when the slot is empty (default `9c`).
    pub piv_slot: String,
    /// Whether to provision an Ed25519 key into an empty slot via `ykman`.
    pub provision: bool,
    /// `ykman` PIV touch policy for a provisioned key (e.g. `always`/`cached`).
    pub touch_policy: String,
    /// `ykman` PIV pin policy for a provisioned key (e.g. `once`/`always`).
    pub pin_policy: String,
    /// `ykman` PIV management key (factory default if unset).
    pub management_key: String,
}

impl Default for Pkcs11Options {
    fn default() -> Self {
        Self {
            module_path: default_ykcs11_module(),
            user_pin: None,
            key_label: None,
            slot_index: 0,
            piv_slot: DEFAULT_PIV_SLOT.to_string(),
            provision: false,
            touch_policy: "cached".to_string(),
            pin_policy: "once".to_string(),
            management_key: "010203040506070801020304050607080102030405060708".to_string(),
        }
    }
}

/// The result of minting a USER federation identity.
#[derive(Debug, Clone)]
pub struct MintedUserIdentity {
    /// The federation `key_id` (FSD-002 `label-fingerprint` form when a label is
    /// given; else `sha256(ed_pubkey)`-derived).
    pub key_id: String,
    /// The shareable **fedcode** — a `usercode` (`CIRIS-V3-…`, carrying the ML-DSA-65
    /// commitment, CIRISVerify#272). Decodes to
    /// [`FedKind::User`](ciris_verify_core::fedcode::FedKind::User) + this `key_id`.
    pub fedcode: String,
    /// Always `"user"` (this mints a USER identity).
    pub identity_type: String,
    /// The Ed25519 signing public key, base64 standard.
    pub pubkey_ed25519_base64: String,
    /// The ML-DSA-65 PQC public key, base64 standard.
    pub pubkey_ml_dsa_65_base64: String,
    /// The honest custody tier the signer reported (`SoftwareOnly`, `Tpm2`, …).
    pub hardware_type: String,
}

/// **The sealed-key store for an identity whose seeds live in `seed_dir`** —
/// `<home>/identity/keys`, resolved from the seed dir's own parent
/// (CIRISServer#621).
///
/// # Why this exists
///
/// The ML-DSA-65 half and its TPM-sealed master were written to
/// `ciris_verify_core::ceg_outbox::keys_dir()`, which is `$CIRIS_HOME/keys` or
/// `~/ciris/keys` — the process's ENVIRONMENT, never the node's `--home`, and
/// the server never sets that variable. So every home on a machine shared one
/// directory keyed by ALIAS alone:
///
/// ```text
/// ~/ciris/keys/{alias}.master.key          ← TPM-sealed master, shared
/// ~/ciris/keys/{alias}.mldsa65.seed.blob   ← the sealed PQC half, shared
/// ```
///
/// `--home ~/ciris-manager-client` therefore isolated the Ed25519 seed, the
/// database and the logs, and NOT the half that matters most; two homes
/// minting the same alias collided, and the second failed to unseal against the
/// first's master (correctly — the plugin storage refuses a wrong-TPM seal
/// rather than re-minting, CIRISVerify#134). A dedicated home is supposed to be
/// a dedicated identity; now it is.
///
/// # What this does NOT reach: a NEWLY MINTED user identity
///
/// `create_federation_identity` seals the ML-DSA half itself, into the global
/// `keys_dir()`, with no parameter for where (CIRISVerify#285). That happens
/// before any code here runs, so a fresh mint writes globally and the resolver
/// below then finds that marker and keeps using it — correctly, because the
/// alternative is minting a second PQC half for a live identity. So today:
///
/// - a DEVICE occurrence (`mint_local_device_occurrence_with`) is fully
///   home-scoped — it does not go through `create_federation_identity`, and
///   both halves land in this home;
/// - a newly minted USER identity seals its ML-DSA half into THIS home too,
///   through verify v16.1.0's `create_federation_identity_in(keys_dir, …)`
///   (CIRISVerify#285), after `preflight_keys_dir` has proved the directory
///   usable. So `--home` now isolates the database, config, logs, the Ed25519
///   seed AND the post-quantum half, and two homes minting the same alias no
///   longer share one file. (A relocation that copied a globally-sealed half
///   into the home used to stand in for this parameter; it is gone, because it
///   had to guess whose half it was moving.)
///
/// # The fallback is deliberate, and it never re-mints
///
/// An identity sealed before this change lives in the legacy directory. When
/// the home store holds nothing for `alias` and the legacy one does, this
/// returns the LEGACY path and says so once — because the alternative is a
/// node that finds no sealed half and mints a fresh one, silently replacing a
/// live identity's post-quantum key (the #134 footgun that corrupted the prior
/// fedID). New material always lands in the home.
/// `<home>/identity/user` → `<home>/identity/keys`, unconditionally.
///
/// The RAW path, with no fallback logic — [`sealed_keys_dir_for`] answers "where
/// is this alias's sealed half actually kept", which may still be the legacy
/// global store. This answers "where does this home keep keys", which is what a
/// relocation needs to know.
fn home_keys_dir(seed_dir: &std::path::Path) -> std::path::PathBuf {
    seed_dir
        .parent()
        .map_or_else(|| seed_dir.join("keys"), |p| p.join("keys"))
}

/// Is a sealed ML-DSA-65 half for `alias` present in `dir`? One question, one
/// spelling — the software seal, its master key, and the TPM plugin's marker.
fn sealed_half_present(dir: &std::path::Path, alias: &str) -> bool {
    dir.join(format!("{alias}.mldsa65.seed.blob")).exists()
        || dir.join(format!("{alias}.master.key")).exists()
        || dir.join(format!("{alias}.tpmplugin_seal")).exists()
}

/// **Move a freshly minted identity's sealed PQC half into THIS home.**
///
/// `create_federation_identity` seals the ML-DSA half itself, into the global
/// `keys_dir()`, with no parameter for where (CIRISVerify#285). So a fresh mint
/// always writes globally, and `sealed_keys_dir_for` then finds that marker and
/// keeps using it — correctly, since the alternative is minting a SECOND PQC
/// half for a live identity. The consequence was that `--home` isolated the
/// database, config, logs and Ed25519 seed while the post-quantum half stayed
/// shared with every other home on the machine, keyed by alias: two homes using
/// the same alias would collide on one file, and "a dedicated home for this
/// identity" was not true of the half that makes it a hybrid identity.
///
/// Relocating is what the server can do without that parameter. RELOCATE, never
/// re-mint: the seed is the identity, so this copies, PROVES the copy opens to
/// the same public key, and only then removes the original.
///
/// Returns the directory the half now lives in. Never fatal — on any doubt the
/// legacy copy is left exactly as it was and the identity keeps working from
/// there; the caller resolves through `sealed_keys_dir_for` either way.
pub(crate) fn sealed_keys_dir_for(seed_dir: &std::path::Path, alias: &str) -> std::path::PathBuf {
    // `<home>/identity/user` → `<home>/identity/keys`. Deriving from the seed
    // dir rather than threading a `ServerConfig` keeps this callable from the
    // mint paths, which take a seed dir and nothing else.
    sealed_keys_dir_in(seed_dir, alias, &crate::gone::verify::ceg_outbox::keys_dir())
}

/// The same resolution against a GIVEN legacy store.
///
/// [`sealed_keys_dir_for`] is this with the global one. The split exists because
/// the relocation takes its legacy store as an argument, and answering "where
/// does this alias live" against a different directory than the one being
/// relocated from is how a failed relocation reported a path with nothing in it
/// — one question, two spellings, and the parameterised caller reading the
/// global anyway. One implementation; the global is a caller's choice.
pub fn sealed_keys_dir_in(
    seed_dir: &std::path::Path,
    alias: &str,
    legacy: &std::path::Path,
) -> std::path::PathBuf {
    let home_keys = home_keys_dir(seed_dir);
    let marker = |dir: &std::path::Path| sealed_half_present(dir, alias);
    if marker(&home_keys) {
        return home_keys;
    }
    if marker(legacy) {
        tracing::info!(
            alias,
            legacy = %legacy.display(),
            home = %home_keys.display(),
            "sealed ML-DSA-65 half found in the LEGACY global key store, not this home's — \
             using it rather than minting a fresh one (CIRISServer#621). Move \
             `{alias}.*` into the home store to isolate this identity; nothing is \
             copied or re-sealed automatically, because re-minting a live PQC half \
             silently replaces the identity (CIRISVerify#134)"
        );
        return legacy.to_path_buf();
    }
    home_keys
}

/// Build the [`UserIdentityConfig`] for `backend` under the user-identity alias
/// `key_id` and its (distinct-from-the-node) `seed_dir`.
pub(crate) fn user_identity_config(
    backend: &UserIdentityBackend,
    key_id: &str,
    seed_dir: PathBuf,
) -> UserIdentityConfig {
    let backend = match backend {
        UserIdentityBackend::PlatformSealed => SigningBackend::PlatformSealed,
        UserIdentityBackend::Software => SigningBackend::Software,
        UserIdentityBackend::Pkcs11(opts) => {
            // Default the PKCS#11 key label to the ykcs11 PIV-slot label when the
            // operator didn't pin one explicitly (matches `ykman` provisioning).
            // CIRISVerify v6.13.0 (#112) resolves the public half via the private
            // key's CKA_ID, so naming the PRIVATE object by label is sufficient.
            let key_label = opts
                .key_label
                .clone()
                .or_else(|| match opts.piv_slot.as_str() {
                    "9c" => Some("Private key for Digital Signature".to_string()),
                    "9a" => Some("Private key for PIV Authentication".to_string()),
                    other => Some(format!("Private key for slot {other}")),
                });
            SigningBackend::Pkcs11(ciris_keyring::pkcs11::Pkcs11Config {
                module_path: opts.module_path.clone(),
                user_pin: opts.user_pin.clone(),
                key_label,
                key_id: None,
                slot_index: opts.slot_index,
            })
        }
    };
    UserIdentityConfig {
        key_id: key_id.to_string(),
        seed_dir,
        backend,
    }
}

/// Open the user-identity **Ed25519** signing half — provisioning an empty
/// YubiKey PIV slot first when the `pkcs11` backend asks for it.
///
/// **verify v6.0.0 divergence (flagged):** the keyring `Software` backend
/// reached through `get_user_identity_signer` is a **P-256 ECDSA**
/// `SoftwareSigner`, but `create_federation_identity` REQUIRES an Ed25519
/// classical half (it rejects `EcdsaP256`). So the `Software` backend is
/// resolved here with a persisted **`Ed25519SoftwareSigner`** seed
/// (`<seed_dir>/<key_id>.ed25519.seed`, minted on first call, `0600`, re-read on
/// re-open) rather than `get_user_identity_signer(Software)`. The
/// `PlatformSealed` / `Pkcs11` backends go through `get_user_identity_signer`
/// (both yield Ed25519).
pub(crate) fn open_user_signer(
    backend: &UserIdentityBackend,
    cfg: &UserIdentityConfig,
    create: bool,
) -> Result<Box<dyn HardwareSigner>> {
    // Software: a persisted Ed25519 seed (the keyring Software backend is ECDSA,
    // which the federation-identity core rejects).
    if let UserIdentityBackend::Software = backend {
        return open_software_ed25519_signer(&cfg.key_id, &cfg.seed_dir);
    }

    // MINT (`create`) of a PlatformSealed identity is the deliberate first-seal:
    // `open_or_create` generates + seals the Ed25519 if absent. RE-OPEN
    // (`!create`) goes through `get_user_identity_signer`, which since verify
    // v7.6.0 (CIRISVerify#134) FAILS LOUD on a missing seal instead of silently
    // minting a fresh (mismatched) key — exactly the footgun that corrupted the
    // prior FedID (Ed25519 kept, ML-DSA silently regenerated → verify failures).
    if create {
        if let UserIdentityBackend::PlatformSealed = backend {
            // Through the tier-aware door: `identity create` on an EXISTING
            // software-tier identity is a re-open, and the keyring's own
            // open_or_create would supersede it once a TPM is visible (#783).
            return crate::key_tier::ed25519_open_or_create(&cfg.key_id, &cfg.seed_dir).map_err(
                |e| anyhow::anyhow!("first-seal the platform-sealed user Ed25519 key: {e}"),
            );
        }
    }

    // RE-OPEN of a platform-sealed identity: read the tier from disk first. A key
    // minted while the TPM was unusable lives in SOFTWARE storage; the keyring's
    // factory, once a TPM appears, mints a TPM master and SUPERSEDES that key on a
    // mere re-open (Eric's desktop, 2026-10-08 → CIRISServer#783).
    if let UserIdentityBackend::PlatformSealed = backend {
        return crate::key_tier::ed25519_open_existing(&cfg.key_id, &cfg.seed_dir).map_err(|e| {
            anyhow::anyhow!(
                "open the user-identity signing key ({}): {e}",
                backend.label()
            )
        });
    }
    match get_user_identity_signer(cfg) {
        Ok(s) => Ok(s),
        Err(e) => {
            // Only the YubiKey path can auto-provision an empty slot via ykman.
            if let UserIdentityBackend::Pkcs11(opts) = backend {
                if opts.provision {
                    tracing::info!(
                        slot = %opts.piv_slot,
                        "no usable key in the PIV slot ({e}); provisioning an Ed25519 key via ykman…"
                    );
                    provision_piv_via_ykman(opts)
                        .context("provision an Ed25519 key into the YubiKey PIV slot via ykman")?;
                    return get_user_identity_signer(cfg).map_err(|e| {
                        anyhow::anyhow!("open the YubiKey signer after provisioning: {e}")
                    });
                }
            }
            Err(anyhow::anyhow!(
                "open the user-identity signing key ({}): {e}",
                backend.label()
            ))
        }
    }
}

/// Resolve a stable software **Ed25519** signing key for the user identity,
/// persisting a 32-byte seed under `seed_dir` so mint + the claim-remote signer
/// re-open the SAME key. `0600` on Unix.
fn open_software_ed25519_signer(
    key_id: &str,
    seed_dir: &std::path::Path,
) -> Result<Box<dyn HardwareSigner>> {
    use ciris_keyring::Ed25519SoftwareSigner;

    std::fs::create_dir_all(seed_dir)
        .with_context(|| format!("create user seed dir {}", seed_dir.display()))?;
    let seed_path = seed_dir.join(format!("{key_id}.ed25519.seed"));
    // ZEROIZING, not a later `.zeroize()` call. `fs::read` lands the key in a heap
    // Vec first, and a manual wipe is skipped by every early return between here
    // and it — which is how the enrol path came to wipe its array while leaving
    // the buffer behind. `Zeroizing` wipes on DROP, so the ? operators below and
    // any panic are covered without anyone remembering.
    let seed: zeroize::Zeroizing<[u8; 32]> = if seed_path.exists() {
        let bytes = zeroize::Zeroizing::new(
            std::fs::read(&seed_path)
                .with_context(|| format!("read user ed25519 seed {}", seed_path.display()))?,
        );
        zeroize::Zeroizing::new(bytes.as_slice().try_into().map_err(|_| {
            anyhow::anyhow!("{} must be a 32-byte ed25519 seed", seed_path.display())
        })?)
    } else {
        let mut s = zeroize::Zeroizing::new([0u8; 32]);
        ciris_crypto::random::fill(&mut *s)
            .map_err(|e| anyhow::anyhow!("mint user ed25519 seed: {e}"))?;
        std::fs::write(&seed_path, *s).with_context(|| format!("write {}", seed_path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&seed_path, std::fs::Permissions::from_mode(0o600));
        }
        s
    };
    let signer = Ed25519SoftwareSigner::from_bytes(&*seed, key_id)
        .map_err(|e| anyhow::anyhow!("load user ed25519 software signer: {e}"))?;
    Ok(Box::new(signer))
}

/// Re-open a **software-minted** identity's own hybrid halves (the persisted
/// Ed25519 seed + the platform-sealed ML-DSA-65 seed, both keyed by `alias`) and
/// wrap them as a verify [`HardwareRootedIdentity`] (a `SelfSigner`) bound to
/// `key_id` (the DERIVED federation id the record is registered under). The
/// caller then produces a self-signed record via
/// [`produce_self_key_record`](ciris_verify_core::federation_self_record::produce_self_key_record)
/// — the single-source producer whose JCS canonicalization + bound-hybrid PoP are
/// byte-exact to what persist's `register_federation_key` verifies. Used to admit
/// a freshly-minted delegate agent as a GENUINELY self-signed row instead of an
/// unsigned directory bypass.
pub(crate) fn open_software_hybrid_identity(
    key_id: &str,
    alias: &str,
    seed_dir: &std::path::Path,
) -> Result<crate::gone::verify::self_at_login::HardwareRootedIdentity> {
    use crate::gone::verify::self_at_login::HardwareRootedIdentity;

    let ed: Arc<dyn HardwareSigner> = Arc::from(open_software_ed25519_signer(alias, seed_dir)?);
    let pqc: Arc<dyn PqcSigner> = Arc::from(
        crate::key_tier::mldsa65_open_existing(alias, &sealed_keys_dir_for(seed_dir, alias))
            .map_err(|e| anyhow::anyhow!("re-open sealed ML-DSA-65 half for '{alias}': {e}"))?,
    );
    HardwareRootedIdentity::new(key_id.to_owned(), ed, pqc)
        .map_err(|e| anyhow::anyhow!("build software-rooted self identity: {e}"))
}

/// **Mint a hardware-rooted USER federation identity.** Opens the Ed25519
/// signing half for `backend`, then calls verify v6.0.0
/// `create_federation_identity(FedKind::User)` which attaches the sealed
/// ML-DSA-65 half, writes the self-signed genesis CEG object to the outbox, and
/// returns the user `key_id` + the `CIRIS-V3-` usercode + the pubkeys.
///
/// `seed_dir` is where the sealed/software Ed25519 seed lives for the
/// `PlatformSealed` / `Software` backends — DISTINCT from the node steward's
/// `identity_dir`. `label` (the human's display name) yields the FSD-002
/// `label-fingerprint` `key_id` when no explicit `fed_key_id` is given.
/// Does this mint become the seed dir's ACTIVE identity?
///
/// `active_user_alias` is a per-seed-dir singleton meaning "the alias whose key
/// is this node's owner", so only a mint that establishes the owner may set it.
/// An agent/delegate mint writes its custody marker like any other and leaves the
/// pointer alone — repointing it would hand the owner's signature to whichever
/// identity was minted most recently.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveAlias {
    /// This IS the owner's identity: record it as the active one.
    Adopt,
    /// A secondary identity (an agent, a delegate). Leave the pointer as it is.
    Leave,
}

pub async fn mint_user_identity(
    backend: UserIdentityBackend,
    key_id_alias: &str,
    label: Option<&str>,
    seed_dir: PathBuf,
    active: ActiveAlias,
) -> Result<MintedUserIdentity> {
    let cfg = user_identity_config(&backend, key_id_alias, seed_dir);

    // 0. WHERE THE ML-DSA HALF LIVES — decided and proved usable BEFORE any key
    //    material exists (CIRISVerify#285, verify v16.1.0).
    //
    //    `sealed_keys_dir_for`, not this home's raw key path. The distinction is
    //    load-bearing for an identity minted BEFORE home scoping: its Ed25519
    //    half is in `seed_dir` while its ML-DSA half exists only in the global
    //    store, so minting against an empty home directory would have
    //    `open_or_create` MINT A SECOND post-quantum half under the same alias
    //    and derived id — the replacement wins the later home-first resolve, and
    //    the identity stops producing signatures its directory record and peers
    //    accept. That is exactly CIRISVerify#134's hazard, and the three-case
    //    plan this collapse replaced had an arm for it. The resolver already
    //    encodes the right answer: the home store when it holds this alias, the
    //    legacy store when IT does (opened, never duplicated), and otherwise
    //    this home — so a NEW identity is home-scoped and an OLD one is reused.
    //
    //    And it runs FIRST. `open_user_signer` writes an Ed25519 seed, creates a
    //    platform seal, and with provisioning can program a PIV slot — none of
    //    it undoable. Preflighting after that left those artifacts behind (and a
    //    slot consumed) for a home whose key store was never usable.
    let keys_dir = sealed_keys_dir_for(&cfg.seed_dir, key_id_alias);
    preflight_keys_dir(&keys_dir).map_err(|e| {
        anyhow::anyhow!(
            "the key store for {key_id_alias} ({}) is unusable, so nothing was minted: {e}",
            keys_dir.display()
        )
    })?;

    // 1. Open the user's Ed25519 signing half (YubiKey / sealed / software).
    let hw_signer = open_user_signer(&backend, &cfg, true)?;
    let hardware_type = format!("{:?}", hw_signer.hardware_type());
    // Honest custody log (the "did it actually use the Secure Enclave?" answer).
    // The keyring names its macOS store `SecureEnclaveSecureBlobStorage` even when
    // SE generation fails with errSecMissingEntitlement and it falls back to a
    // keychain/software P-256 wrapper — so its "Using Secure Enclave-backed" line is
    // misleading. The signer's REAL tier is reported here: a fallback shows
    // `SoftwareOnly` / hw_backed=false. (verify keyring log fix tracked upstream.)
    let hw_backed = !hardware_type.contains("SoftwareOnly");
    tracing::info!(
        backend = backend.label(),
        custody = %hardware_type,
        hw_backed,
        "USER fed-ID mint — ACTUAL custody class (hw_backed=false ⇒ no hardware secure \
         storage available to this process; e.g. an unsigned/unentitled macOS CLI cannot \
         reach the Secure Enclave and falls back to keychain/software)"
    );
    let hw_signer: Arc<dyn HardwareSigner> = Arc::from(hw_signer);

    // #247 (CIRISVerify#89): the RECORDED federation key_id is the FSD-003 DERIVED
    // form `derive_key_id(<alias>, <ed_pub>)` (= `<alias>-<fp>`) — the same scheme
    // the NODE uses (compose.rs `cfg.key_id`), so a peer can re-derive + verify it
    // from the pubkey. The keystore ALIAS stays the seed/seal storage key. We read
    // the pubkey BEFORE the mint to derive the id, then pass `seal_alias = <alias>`
    // so create_federation_identity seals the ML-DSA half under the alias while
    // recording the derived id — re-open by the alias reproduces it (no custody
    // migration / no lockout).
    let ed_pub_pre = hw_signer
        .public_key()
        .await
        .map_err(|e| anyhow::anyhow!("read user Ed25519 pubkey for key_id derivation: {e}"))?;
    let derived_key_id = crate::gone::verify::fedcode::derive_key_id(key_id_alias, &ed_pub_pre);

    // 2. Mint the hybrid hardware-rooted identity. verify v6.0.0 attaches the
    //    sealed ML-DSA-65 half internally + emits the genesis CEG object + the
    //    fedcode. A touch-required YubiKey blocks on the signature until tapped.
    // The seal lands in the directory chosen at step 0 — this home for a new
    // identity, the legacy global store for one that predates home scoping
    // (opened, never replaced). Migration of live material stays a deliberate
    // operator act, as verify's own doc says.
    let now = chrono::Utc::now().to_rfc3339();
    let created = create_federation_identity_in(
        &keys_dir,
        Arc::clone(&hw_signer),
        // identity_type "user" → FedKind::User (the accountable human).
        "user",
        // Record under the DERIVED key_id (#247). `label` flows into the fedcode's
        // alias_hint.
        Some(derived_key_id.clone()),
        label,
        // v14.0.0: the window is a checked type, not two loose strings —
        // `Validity::checked` is the ONLY constructor, so an instant nothing can
        // compare against cannot reach a signed record (CIRISVerify#268). `None`
        // expiry keeps today's behaviour; see the note at the accord producers.
        crate::gone::verify::federation_identity::Validity::checked(&now, None)
            .map_err(|e| anyhow::anyhow!("validity window for the federation identity: {e}"))?,
        // seal_alias = the keystore alias: seal/re-open the ML-DSA half (and the
        // software Ed25519 seed) under `<alias>` while the recorded id is derived.
        Some(key_id_alias),
        // No transport hint on a self-minted user fed-ID (#172).
        &[],
    )
    .await
    .map_err(|e| anyhow::anyhow!("create_federation_identity (user): {e}"))?;

    // Persist the genesis object to the CEG outbox so the local node drains +
    // admits the new user key into federation_keys (same as the CLI).
    created
        .object
        .write_to_outbox(&created.key_id)
        .map_err(|e| anyhow::anyhow!("write genesis CEG object to outbox: {e}"))?;

    // The pubkeys for the response: Ed25519 off the signer, ML-DSA-65 off the
    // sealed PQC half (re-opened from keys_dir, sealed under the keystore ALIAS
    // via `seal_alias` — NOT `created.key_id`, which is now the derived form).
    let ed_pub = hw_signer
        .public_key()
        .await
        .map_err(|e| anyhow::anyhow!("read user Ed25519 public key: {e}"))?;
    // Re-open from the SAME directory the mint sealed into — resolving again
    // would be a second answer to a question already settled at step 0.
    let pqc_dir = keys_dir.clone();
    let pqc = crate::key_tier::mldsa65_open_existing(key_id_alias, &pqc_dir)
        .map_err(|e| anyhow::anyhow!("re-open sealed ML-DSA-65 half: {e}"))?;
    let ml_pub = pqc
        .public_key()
        .await
        .map_err(|e| anyhow::anyhow!("read user ML-DSA-65 public key: {e}"))?;

    // ── THE TWO SIDECARS, WRITTEN BY THE MINT ────────────────────────────────
    //
    // These used to be written by `POST /v1/self/identity` and by nothing else,
    // so an identity minted any other way could never be re-opened. That is not
    // hypothetical: `provision_user_identity` (the CLI, and how a mesh node gets
    // its owner fed-ID) mints under the default `<keystore_alias>-user` alias and
    // wrote neither — while `owner_signer_capsule::acquire` is handed the
    // owner-binding's DERIVED key_id. With no pointer, `active_user_alias`
    // returns that derived id unchanged, the resolver looks for
    // `<derived>.ed25519.seed`, and the file on disk is `<alias>.ed25519.seed`.
    // The node then refuses every chat message with
    // `chat.author_signer_unavailable: NoFedIdentity` — a claimed node that
    // cannot sign as its own owner.
    //
    // Single-node tests never saw it because the FIXTURE wrote both files by
    // hand. A fixture writing what production cannot is the tell, every time.
    //
    // They belong here because they describe the mint: WHICH backend actually
    // held the key (after any ladder fallback — `backend` is the rung that
    // succeeded, not the one requested) and WHICH alias is now current. Every
    // caller gets them, and the route's own copies are gone.
    write_user_backend_marker(&cfg.seed_dir, key_id_alias, backend.label());
    // The label as typed, kept beside the key (0.6.7): the owner's display
    // name until they state another (`crate::names`).
    if let Some(l) = label {
        crate::names::remember_label(&cfg.seed_dir, key_id_alias, l);
    }
    if active == ActiveAlias::Adopt {
        if let Err(e) = crate::write_active_user_alias(&cfg.seed_dir, key_id_alias) {
            // Not fatal — the identity IS minted and the seed IS on disk. But say
            // exactly what breaks, because the symptom appears much later and
            // somewhere else entirely.
            tracing::warn!(
            error = %e,
            alias = %key_id_alias,
            seed_dir = %cfg.seed_dir.display(),
            "minted the user fed-ID but could not record the active_user_alias \
             pointer — owner-signer resolution falls back to the alias it was \
             handed, so if that is the DERIVED key_id (which is what the owner \
             signer capsule passes) this identity will not be found and the node \
                 will refuse to sign as its owner"
            );
        }
    }

    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD;
    Ok(MintedUserIdentity {
        key_id: created.key_id,
        fedcode: created.code,
        identity_type: crate::gone::persist::federation::types::identity_type::USER.to_string(),
        pubkey_ed25519_base64: b64.encode(&ed_pub),
        pubkey_ml_dsa_65_base64: b64.encode(&ml_pub),
        hardware_type,
    })
}

// ─── Portable software identity occurrence (CIRISServer — bootstrap) ──────────

/// A freshly-minted **portable software** hybrid keyset: both halves as plaintext
/// seeds in a chosen directory (a USB key) + the self-signed proof-of-possession
/// record needed to register it. Unlike [`mint_user_identity`] (which seals the
/// ML-DSA-65 half under the platform secure store at `keys_dir()`), this writes
/// BOTH halves to the target directory so the keyset is genuinely portable to
/// another device — the explicitly-accepted INSECURE software trade-off.
pub struct PortableSoftwareKeyset {
    /// CIRISServer#621 — what the DEVICE key's classical half actually is, when
    /// this keyset was minted with [`DeviceCustody::PlatformSealed`]. `None` for
    /// a software keyset (nothing was sealed) — and never the REQUESTED custody:
    /// `SealedEd25519Signer::open_or_create` falls back to encrypted software
    /// where there is no TPM/SE, so this carries the seal's own answer.
    pub device_hardware_type: Option<ciris_keyring::HardwareType>,
    /// The derived federation `key_id` (`derive_key_id(alias, ed_pub)`).
    pub key_id: String,
    /// The keystore **alias** the seeds are named/keyed under (`derive_key_id`'s
    /// label INPUT). Carried so the associate step can re-open under the SAME alias
    /// and reproduce the SAME `key_id` (re-opening under a different alias would
    /// re-derive a DIFFERENT id — the occurrence identity would not survive the
    /// move). The mint records it in the manifest + the `.backend` filename stem.
    pub alias: String,
    /// The shareable `CIRIS-V3-…` usercode (FedKind::User; carries the ML-DSA-65 commitment).
    pub fedcode: String,
    /// Always `"user"`.
    pub identity_type: String,
    /// The new key's self-signed `SignedKeyRecord` (proof-of-possession) — pass
    /// straight to `Engine::register_federation_key`.
    pub key_record: crate::gone::persist::federation::SignedKeyRecord,
    /// The self content-encryption pubkeys (x25519 + ML-KEM-768) **derived from
    /// the Ed25519 base seed** (CIRISVerify#151 / verify v8.3.0). Attaching these
    /// to the occurrence admits it into the Self-DEK cascade; because they are a
    /// deterministic function of the seed, any device that restores this keyset
    /// re-derives the IDENTICAL keypair (CIRISPersist#304 wrap-once). `None` only
    /// if the derive ever fails (logged; the bind then fail-secure excludes it).
    pub encryption_pubkeys: Option<crate::gone::persist::federation::EncryptionPubkeys>,
    /// The seed/marker filenames written into the target dir (names only — NO
    /// private bytes leave the node).
    pub files_written: Vec<String>,
}

/// The conventional portable-keyset seed filenames for an `alias`. Named by the
/// ALIAS (not the derived key_id) so re-opening under the alias reproduces the id.
fn portable_ed_seed_name(alias: &str) -> String {
    format!("{alias}.ed25519.seed")
}
fn portable_mldsa_seed_name(alias: &str) -> String {
    format!("{alias}.mldsa65.seed")
}
fn portable_backend_marker_name(alias: &str) -> String {
    format!("{alias}.backend")
}

#[cfg(unix)]
fn write_seed_0600(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, bytes).with_context(|| format!("write {}", path.display()))?;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    Ok(())
}
#[cfg(not(unix))]
fn write_seed_0600(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
    std::fs::write(path, bytes).with_context(|| format!("write {}", path.display()))
}

/// **Derive the self content-encryption pubkeys from an Ed25519 base seed.**
///
/// Mirrors `ciris_crypto::secp256k1::derive_wallet_keypair`: HKDF-SHA256 over the
/// seed with per-scheme domain separation (CIRISVerify#151, verify v8.3.0). Returns
/// the **public** halves only (x25519 32 B + ML-KEM-768 ek 1184 B, base64) — the
/// private halves are zeroed inside `ciris_crypto::self_enc` and re-derived on use.
///
/// This is THE portability primitive for the self-DEK: it is a pure function of the
/// seed, so every device that holds the seed (the original or a restore) re-derives
/// the IDENTICAL keypair. The self-DEK is therefore wrapped once to this pubkey
/// (CIRISPersist#304) and any seed-holder opens it — no per-device re-key ceremony.
pub fn derive_self_enc_pubkeys(
    ed25519_seed: &[u8; 32],
) -> Result<crate::gone::persist::federation::EncryptionPubkeys> {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD;
    let (_x_secret, x_public) = ciris_crypto::self_enc::derive_self_enc_x25519(ed25519_seed);
    let (_ml_dk_seed, ml_ek_public) =
        ciris_crypto::self_enc::derive_self_enc_mlkem768(ed25519_seed)
            .map_err(|e| anyhow::anyhow!("derive self ML-KEM-768 content-enc key: {e}"))?;
    Ok(crate::gone::persist::federation::EncryptionPubkeys {
        x25519_base64: b64.encode(x_public),
        ml_kem_768_base64: b64.encode(ml_ek_public),
    })
}

/// **Mint a fresh portable SOFTWARE identity occurrence keyset** into `target_dir`.
///
/// Generates two 32-byte seeds (Ed25519 + ML-DSA-65), writes them as `0600` seed
/// files keyed by `alias` (`<alias>.ed25519.seed`, `<alias>.mldsa65.seed`) plus an
/// `<alias>.backend` marker into `target_dir`, derives the federation `key_id` from
/// `derive_key_id(alias, ed_pub)`, and produces the self-signed PoP
/// `SignedKeyRecord` via the verify-native `produce_self_key_record` so it
/// registers through the canonical fail-secure admission gate.
///
/// The seeds are named by `alias` (NOT the derived id) on purpose: re-opening them
/// under the SAME alias on another device reproduces the SAME `key_id`
/// (`hardware_user_local_signer` re-derives `derive_key_id(alias, ed_pub)`), so the
/// occurrence identity survives the move. `alias` is also the fedcode's alias hint.
///
/// The whole keyset is software — there is NO hardware seal. That is the labeled,
/// deliberate trade-off (a copy that can MOVE to another device). The seeds never
/// cross the wire; only the public record + filenames are returned.
pub async fn mint_portable_software_occurrence(
    target_dir: &std::path::Path,
    alias: &str,
) -> Result<PortableSoftwareKeyset> {
    use ciris_crypto::{ClassicalSigner as _, Ed25519Signer, MlDsa65Signer};
    use crate::gone::verify::self_at_login::HybridSigningIdentity;

    std::fs::create_dir_all(target_dir)
        .with_context(|| format!("create portable target dir {}", target_dir.display()))?;

    // Generate both 32-byte seeds. Zeroizing so they leave no copy behind on the
    // several `?` paths between here and the write.
    let mut ed_seed = zeroize::Zeroizing::new([0u8; 32]);
    let mut ml_seed = zeroize::Zeroizing::new([0u8; 32]);
    ciris_crypto::random::fill(&mut *ed_seed)
        .map_err(|e| anyhow::anyhow!("mint ed25519 seed: {e}"))?;
    ciris_crypto::random::fill(&mut *ml_seed)
        .map_err(|e| anyhow::anyhow!("mint ml-dsa-65 seed: {e}"))?;

    let ed = Ed25519Signer::from_seed(&*ed_seed)
        .map_err(|e| anyhow::anyhow!("build ed25519 signer from seed: {e}"))?;
    let mldsa = MlDsa65Signer::from_seed(&*ml_seed)
        .map_err(|e| anyhow::anyhow!("build ml-dsa-65 signer from seed: {e}"))?;

    // Self content-encryption pubkeys, DERIVED from the Ed25519 seed (verify v8.3.0
    // #151). The seed is the portable secret this keyset carries, so deriving here
    // means a restore re-derives the IDENTICAL keypair → the occurrence enters the
    // Self-DEK cascade and the wrap is shared across every seed-holder (#304).
    let encryption_pubkeys = match derive_self_enc_pubkeys(&ed_seed) {
        Ok(pk) => Some(pk),
        Err(e) => {
            tracing::warn!(error = %e, "portable mint: self content-enc derive failed — \
                this occurrence will be fail-secure EXCLUDED from the self-DEK cascade");
            None
        }
    };

    let ed_pub = ed
        .public_key()
        .map_err(|e| anyhow::anyhow!("read ed25519 pubkey: {e}"))?;
    // key_id derived from the ALIAS (the re-open input) so a device re-opening the
    // seeds under `alias` reproduces this exact id.
    let key_id = fedcode::derive_key_id(alias, &ed_pub);

    // The ML-DSA-65 public key, taken before the signer moves into the identity:
    // the fedcode below commits to it (CIRISVerify#272).
    let mldsa_pub_for_commitment = ciris_crypto::PqcSigner::public_key(&mldsa)
        .map_err(|e| anyhow::anyhow!("ml-dsa-65 public key for the fedcode commitment: {e}"))?;
    // The hybrid identity (a verify SelfSigner) over the two software halves.
    let identity = HybridSigningIdentity::new(key_id.clone(), ed, mldsa);

    // Self-signed genesis proof-of-possession (the exact bytes the persist
    // register gate recomputes). Bridged verify→persist by the structurally
    // identical JSON shape (the accord-holder path round-trips the same way).
    let now = chrono::Utc::now().to_rfc3339();
    let v_rec = crate::gone::verify::federation_self_record::produce_self_key_record(
        &identity,
        "user",
        &now,
        crate::identity_ttl::valid_until_str().as_deref(),
        &[],
    )
    .await
    .map_err(|e| anyhow::anyhow!("produce portable self key record: {e}"))?;
    let key_record: crate::gone::persist::federation::SignedKeyRecord =
        serde_json::from_value(serde_json::to_value(&v_rec)?)
            .map_err(|e| anyhow::anyhow!("bridge verify→persist SignedKeyRecord: {e}"))?;

    // The shareable usercode.
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD;
    // EMPTY, and deliberately so — verify v14.1.0 / CIRISVerify#269.
    //
    // A v3 code MAY embed the owner's nodes so a stranger can reach them
    // without holding the federation directory (the phone-class case CC
    // 5.4.6 names, where a peer "cannot hold the full directory"). This
    // mint happens during first run, BEFORE any node is owner-bound, so
    // there is nothing truthful to embed and a guess would be worse than
    // silence.
    //
    // An empty list adds nothing to the code. (The code is v3 all the same
    // since verify v14.2.0, because the PQC commitment below rides the v3
    // tail; a v3 code with no nodes still resolves through the directory
    // exactly as a v2 one did — see `resolve_contact`.)
    //
    // A populated one belongs where the owner's node set is known and
    // current — the announce/promote path, not identity minting — and each
    // entry must carry the NODE's transport Ed25519, never this user key.
    // `encode` refuses the latter outright, which is CIRISServer#335 made
    // unencodable rather than merely documented.
    // THE COMMITMENT to this identity's post-quantum half (verify v14.2.0,
    // CIRISVerify#272 — ours). A code names an Ed25519 key, and persist
    // takes `federation_keys` writes at `algorithm: "hybrid"` only, so a
    // code with no way to bind the ML-DSA half could never produce a
    // conformant registration: `ReadyFromCode` was unreachable in
    // practice. The key itself (1952 bytes) cannot ride a scannable code;
    // its SHA-256 can. A host that admits this code fetches the ML-DSA body
    // through the Key Pull and calls `verify_pulled_ml_dsa_65_pubkey`
    // against this digest before writing the hybrid row — and that check
    // fails CLOSED when the commitment is absent, so a code minted without
    // it is not a hybrid registration path at all. Same bytes as the
    // record above: the commitment is over the pubkey the self-record
    // registers, so first use proves joint control of both halves.
    //
    // verify v15.0.0: `FedCode` is `#[non_exhaustive]` (CIRISVerify#274), so the
    // code is built through its constructor — `new` + the hints it carries. The
    // owned-node list stays EMPTY here (see above) and is simply not set.
    let fedcode = fedcode::encode(
        &fedcode::FedCode::new(fedcode::FedKind::User, key_id.clone(), b64.encode(&ed_pub))
            .with_alias_hint(alias.to_string())
            .with_ml_dsa_65_pubkey_sha256({
                use sha2::Digest as _;
                hex::encode(sha2::Sha256::digest(mldsa_pub_for_commitment.as_slice()))
            }),
    )
    .map_err(|e| anyhow::anyhow!("encode portable fedcode: {e}"))?;

    // Persist BOTH seeds + the custody marker to the target dir (0600), keyed by the
    // alias. Only AFTER the record is built, so a crypto failure leaves no partial
    // keyset behind.
    let ed_path = target_dir.join(portable_ed_seed_name(alias));
    let ml_path = target_dir.join(portable_mldsa_seed_name(alias));
    let marker_path = target_dir.join(portable_backend_marker_name(alias));
    write_seed_0600(&ed_path, &*ed_seed)?;
    write_seed_0600(&ml_path, &*ml_seed)?;
    std::fs::write(&marker_path, "software")
        .with_context(|| format!("write {}", marker_path.display()))?;

    Ok(PortableSoftwareKeyset {
        device_hardware_type: None,
        key_id,
        alias: alias.to_string(),
        fedcode,
        identity_type: crate::gone::persist::federation::types::identity_type::USER.to_string(),
        key_record,
        encryption_pubkeys,
        files_written: vec![
            portable_ed_seed_name(alias),
            portable_mldsa_seed_name(alias),
            portable_backend_marker_name(alias),
        ],
    })
}

/// **Mint THIS device's own occurrence keyset**, ready for the local signer to
/// re-open (CIRISServer#391).
///
/// [`mint_portable_software_occurrence`] writes both halves as raw seed files,
/// which is right for the PORTABLE case — the point there is that the keyset
/// travels. It is wrong for a key this device mints for itself:
/// `hardware_user_local_signer` opens the Ed25519 half from a seed file but the
/// ML-DSA-65 half from the PLATFORM-SEALED store, so a raw `<alias>.mldsa65.seed`
/// sitting in the seed dir is a private half that is both unusable and at rest in
/// the clear.
///
/// So this mints, SEALS the post-quantum half under `alias`, and removes the raw
/// file. Afterwards the device's own private material exists once, sealed.
///
/// # This is not the copier coming back
///
/// The deleted `reseal_portable_mldsa` sealed a half COPIED from another device,
/// which is what put one key on two machines. This seals a half THIS DEVICE JUST
/// GENERATED and has never shared. Same mechanism, opposite direction —
/// `tests/no_key_material_is_copied.rs` holds the line by forbidding the copy,
/// not the seal.
pub async fn mint_local_device_occurrence(
    seed_dir: &std::path::Path,
    alias: &str,
) -> Result<PortableSoftwareKeyset> {
    mint_local_device_occurrence_with(seed_dir, alias, DeviceCustody::default()).await
}

/// The custody of a DEVICE key this node is about to mint (CIRISServer#621).
///
/// Distinct from the custody of whoever AUTHORIZES the enrolment (the
/// `/v1/self/associate` matrix): this is the key the device will hold and sign
/// as for the rest of its life. This minted a plain software Ed25519 seed, so a
/// manager-client enrolled from a hardware-held identity still acted with a
/// FILE — the private half of the key that configures agents on the owner's
/// behalf, sitting at rest in the clear.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DeviceCustody {
    /// TPM/SE-sealed Ed25519: the material exists once, sealed to THIS host,
    /// and cannot be lifted to another machine. **Opt-in, not the default —
    /// yet.** It should be the default (a device key is a per-device key,
    /// which is the whole reason enrolment mints one instead of copying the
    /// identity's), and making it so is a MIGRATION, not a flag flip: every
    /// re-open that names a custody explicitly — rather than reading the
    /// `.backend` marker through `resolve_user_signer` — would find no seed and
    /// mint a fresh key under the same alias, silently changing the
    /// occurrence's `key_id`. `tests/portable_occurrence.rs` caught exactly
    /// that within a minute of trying it. Tracked on CIRISServer#621: audit the
    /// explicit-custody re-opens, then flip, with existing device keys left on
    /// their current custody.
    PlatformSealed,
    /// A raw Ed25519 seed file — today's behaviour, and the default so this
    /// change adds a capability without moving anyone's key.
    #[default]
    Software,
}

/// **Can this host seal a device key in HARDWARE right now?** (CIRISServer#639)
///
/// `Ok(diagnostics)` when the platform storage the keyring would hand a
/// [`DeviceCustody::PlatformSealed`] mint is hardware-backed; `Err(why)` when it
/// is not — no TPM plugin loaded (a clean `pip install ciris-server` ships none;
/// the plugin rides the `ciris-verify` package), no device, or a Secure Enclave
/// the process is not entitled to.
///
/// It exists because the mint cannot say so itself: `SealedEd25519Signer::
/// open_or_create` degrades to ENCRYPTED SOFTWARE storage where there is no
/// hardware, and a request that asked for `tpm` answered 200 with a software
/// key at rest beside its unwrap key. The associate route asks this FIRST, and
/// refuses before anything is opened, minted or bound.
///
/// The probe opens the same `create_platform_storage` the seal would, in a
/// throwaway directory it removes afterwards. On a TPM that seals one random
/// master under a throwaway alias; no identity key is minted, stored or bound.
/// `is_hardware_available()` is NOT the answer: on Linux it reports a TPM
/// device node, which is exactly the host #639 was filed from — device present,
/// plugin absent, storage software.
///
/// # Errors
/// A sentence naming why sealed storage is unavailable.
pub fn hardware_sealed_storage_probe() -> std::result::Result<String, String> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NTH: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "ciris-seal-probe-{}-{}",
        std::process::id(),
        NTH.fetch_add(1, Ordering::Relaxed)
    ));
    let out = match ciris_keyring::create_platform_storage("ciris-seal-probe", &dir) {
        Ok(storage) if storage.is_hardware_backed() => Ok(storage.diagnostics()),
        Ok(storage) => Err(format!(
            "the platform storage available to this process is not hardware-backed ({}). \
             On Linux, TPM custody needs the ciris-tpm-plugin library (set CIRIS_TPM_PLUGIN, \
             or install the ciris-verify package, which ships it)",
            storage.diagnostics()
        )),
        Err(e) => Err(format!("platform storage could not be opened: {e}")),
    };
    if let Err(e) = std::fs::remove_dir_all(&dir) {
        if e.kind() != std::io::ErrorKind::NotFound {
            tracing::warn!(dir = %dir.display(), error = %e, "sealed-storage probe: could not remove its throwaway directory");
        }
    }
    out
}

/// Does `alias` already hold device key material under `seed_dir` (either
/// half)? The mint below refuses such an alias; callers ask first to refuse by
/// name.
pub fn device_alias_holds_keys(seed_dir: &std::path::Path, alias: &str) -> bool {
    seed_dir.join(portable_ed_seed_name(alias)).exists()
        || sealed_half_present(&home_keys_dir(seed_dir), alias)
}

/// [`mint_local_device_occurrence`] with an explicit custody for the classical
/// half.
///
/// The PQC half is sealed either way: no hardware SIGNS ML-DSA-65 yet, so
/// "sealed at rest" is the whole of that choice. Both halves land in THIS
/// home's key store — see [`sealed_keys_dir_for`].
pub async fn mint_local_device_occurrence_with(
    seed_dir: &std::path::Path,
    alias: &str,
    custody: DeviceCustody,
) -> Result<PortableSoftwareKeyset> {
    use ciris_keyring::sealed_mldsa65::SealedMlDsa65Signer;

    // NEVER OVER A LIVE ALIAS. `SealedMlDsa65Signer::open_or_create` OPENS a
    // sealed half already kept under `alias` and ignores the seed it is handed,
    // while the raw Ed25519 seed below is simply overwritten — so a second mint
    // under one alias returned a key record whose ML-DSA-65 half is not the one
    // the signer re-opens, and every hybrid row that key signed was refused at
    // the ingest gate (an add-device retried after its 503 did exactly this,
    // CIRISServer#793). The caller retires the old keys first, or picks another
    // alias.
    if device_alias_holds_keys(seed_dir, alias) {
        anyhow::bail!(
            "{alias} already holds key material in {} — a device key is minted once per \
             alias; retire the old keys before minting again",
            seed_dir.display()
        );
    }

    let mut keyset = mint_portable_software_occurrence(seed_dir, alias).await?;
    let mut sealed_hardware_type: Option<ciris_keyring::HardwareType> = None;

    let raw_pqc = seed_dir.join(portable_mldsa_seed_name(alias));
    let seed_bytes = zeroize::Zeroizing::new(
        std::fs::read(&raw_pqc)
            .with_context(|| format!("read freshly-minted pqc seed {}", raw_pqc.display()))?,
    );
    let seed32 =
        zeroize::Zeroizing::new(<[u8; 32]>::try_from(seed_bytes.as_slice()).map_err(|_| {
            anyhow::anyhow!("freshly-minted ML-DSA-65 seed is not 32 bytes — refusing to seal")
        })?);

    // THIS HOME's store, never the legacy global fallback `sealed_keys_dir_for`
    // can answer: a fresh key has no legacy half to honour, and a stale one kept
    // there under the same alias (another home, an earlier run) is what
    // `open_or_create` would open in place of this seed. Re-opens resolve
    // home-first, so they find it here.
    let keys_dir = home_keys_dir(seed_dir);
    std::fs::create_dir_all(&keys_dir)
        .with_context(|| format!("create keys_dir {}", keys_dir.display()))?;
    SealedMlDsa65Signer::open_or_create(alias, &keys_dir, Some(&*seed32))
        .map_err(|e| anyhow::anyhow!("seal this device's own ML-DSA-65 half under {alias}: {e}"))?;

    // THE CLASSICAL HALF, under the custody the caller asked for. Same shape as
    // the PQC half above: adopt the freshly-minted seed into the sealed store,
    // then remove the raw file once the seal round-trips. The key_id does not
    // move — it was derived from this pubkey at mint and the seal adopts the
    // same seed — so the occurrence's identity is unchanged by its custody.
    if custody == DeviceCustody::PlatformSealed {
        use ciris_keyring::sealed_ed25519::SealedEd25519Signer;
        let raw_ed = seed_dir.join(portable_ed_seed_name(alias));
        let ed_bytes =
            zeroize::Zeroizing::new(std::fs::read(&raw_ed).with_context(|| {
                format!("read freshly-minted ed25519 seed {}", raw_ed.display())
            })?);
        let ed32 =
            zeroize::Zeroizing::new(<[u8; 32]>::try_from(ed_bytes.as_slice()).map_err(|_| {
                anyhow::anyhow!("freshly-minted Ed25519 seed is not 32 bytes — refusing to seal")
            })?);
        // INTO `seed_dir`, NOT `keys_dir`. The two halves have two resolvers and
        // they look in different places: `open_user_signer(PlatformSealed)` opens
        // the Ed25519 seal from `UserIdentityConfig.seed_dir`
        // (`<home>/identity/user`), while the PQC half is re-opened from
        // `sealed_keys_dir_for` (`<home>/identity/keys`). Sealing the classical
        // half into the PQC store would leave the resolver with nothing to open —
        // an enrolment that reports success and hands back an occurrence that
        // cannot sign, after the raw seed has already been deleted (Codex review
        // on PR #620). Both are home-scoped; each goes where its own re-open
        // looks.
        let sealed = match SealedEd25519Signer::open_or_create(alias, seed_dir, Some(&*ed32)) {
            Ok(sealed) => sealed,
            Err(e) => {
                // A FAILED ENROLMENT MUST NOT LEAVE PLAINTEXT AT REST. We got
                // here through `mint_portable_software_occurrence`, which has
                // already written both raw seeds and a `software` marker; the
                // caller is about to see an error, the alias is never returned,
                // and nothing is registered. Leaving the seeds behind would mean
                // a request that failed still put an unreferenced private key on
                // disk — under a random alias nobody will ever come back to
                // clean up. Best-effort by necessity (we are already on the
                // error path and the original failure is what the caller needs),
                // but each miss is named.
                for orphan in [&raw_ed, &raw_pqc] {
                    if let Err(rm) = std::fs::remove_file(orphan) {
                        if rm.kind() != std::io::ErrorKind::NotFound {
                            tracing::warn!(
                                path = %orphan.display(),
                                error = %rm,
                                "sealed-device mint failed AND its raw seed could not be \
                                 removed — a private key is at rest for an enrolment that \
                                 did not happen; delete it by hand"
                            );
                        }
                    }
                }
                let marker = user_backend_marker_path(seed_dir, alias);
                if let Err(rm) = std::fs::remove_file(&marker) {
                    if rm.kind() != std::io::ErrorKind::NotFound {
                        tracing::warn!(marker = %marker.display(), error = %rm, "…and its backend marker remains");
                    }
                }
                return Err(anyhow::anyhow!(
                    "seal this device's own Ed25519 half under {alias}: {e}"
                ));
            }
        };
        // What the seal ACTUALLY is: `open_or_create` falls back to encrypted
        // software where there is no TPM/SE, and a response that reported `tpm`
        // regardless would let an audit log call a software-custodied occurrence
        // hardware-backed.
        sealed_hardware_type = Some(ciris_keyring::HardwareSigner::hardware_type(&sealed));
        // THE MARKER BEFORE THE DELETION, and as a failure. The order is the
        // whole safety property: between removing the raw seed and recording the
        // custody there is a window in which the key exists ONLY in the sealed
        // store and nothing on disk says so. A best-effort write that lost that
        // race left a registered occurrence whose next re-open asks for
        // `Software`, finds no seed, and mints a fresh key — active, bound, and
        // unable to sign. Write first: a marker naming a seal that does not
        // exist yet is recoverable (the raw seed is still there), a deletion
        // with no marker is not.
        write_user_backend_marker_strict(
            seed_dir,
            alias,
            UserIdentityBackend::PlatformSealed.label(),
        )?;
        std::fs::remove_file(&raw_ed).with_context(|| {
            format!(
                "remove the raw Ed25519 seed {} after sealing",
                raw_ed.display()
            )
        })?;
        // The response describes the FINAL artifacts. The raw seed is gone, so
        // listing it would have an operator looking for a plaintext device key
        // that does not exist — and treating it as the installed one. Same
        // shape as the PQC half's swap below.
        keyset
            .files_written
            .retain(|f| f != &portable_ed_seed_name(alias));
        keyset
            .files_written
            .push(format!("{alias} (Ed25519 sealed)"));
        // THE MARKER IS THE BRIDGE. `resolve_user_signer` re-opens a user
        // identity under the custody this file names; without it every re-open
        // would ask for `Software`, find no seed (we just removed it), and MINT
        // A FRESH KEY under the same alias — a different key_id, an occurrence
        // that no longer resolves to itself. Caught by
        // `tests/portable_occurrence.rs` the first time the seal was made the
        // default: the test re-opened device 2 as Software and got a new id.
        // One custody, written where the resolver already looks — above, before
        // the raw seed was removed.
        tracing::info!(
            alias,
            keys_dir = %keys_dir.display(),
            "device key SEALED — this occurrence's classical half exists once, sealed to this \
             host, no raw seed remains at rest, and the `.backend` marker records the custody \
             so every re-open resolves the SAME key (CIRISServer#621)"
        );
    }
    // Remove the raw half ONLY after the seal round-trips — a failed seal must not
    // leave the device with neither copy.
    keyset.device_hardware_type = sealed_hardware_type;
    std::fs::remove_file(&raw_pqc)
        .with_context(|| format!("remove the raw pqc seed {}", raw_pqc.display()))?;
    keyset
        .files_written
        .retain(|f| f != &portable_mldsa_seed_name(alias));
    keyset
        .files_written
        .push(format!("{alias} (ML-DSA-65 sealed)"));

    Ok(keyset)
}

/// **Open a portable keyset TRANSIENTLY, to authorize with — never to keep.**
///
/// Reads `<alias>.{ed25519,mldsa65}.seed` out of `dir` into memory and builds the
/// hybrid signing identity they represent. Nothing is written, nothing is sealed,
/// and the seeds are zeroized before this returns.
///
/// # Why this exists instead of installing the keyset
///
/// A self is a roster of `identity_occurrence` rows over one root identity, and
/// `signer_acts_for` treats any ACTIVE occurrence as a full stand-in. So adding a
/// device means minting a FRESH key on it and binding that as an occurrence — the
/// existing key only ever AUTHORIZES the binding. Copying the private half onto
/// the new device instead makes one key exist in two places, which is what makes
/// `/v1/self/occurrence/revoke` meaningless: revoking a shared key kills every
/// device that holds it (CIRISServer#391).
///
/// Possession of the identity's private key IS the authorization to enrol a
/// device under it — the same standard the mint path applies to the locally-held
/// primary. This function is how that possession is proven without persisting it.
pub fn open_portable_identity_transiently(
    dir: &std::path::Path,
    alias: &str,
) -> Result<crate::gone::verify::self_at_login::HybridSigningIdentity> {
    use ciris_crypto::{ClassicalSigner as _, Ed25519Signer, MlDsa65Signer};
    use crate::gone::verify::self_at_login::HybridSigningIdentity;

    let read32 = |name: String| -> Result<zeroize::Zeroizing<[u8; 32]>> {
        let path = dir.join(&name);
        // BOTH the heap buffer and the array. `fs::read` lands the key in a Vec
        // first, so wiping only the copy leaves the original in freed allocator
        // memory. `Zeroizing` wipes on DROP rather than at a call someone has to
        // remember, which is what makes the `?` below safe.
        let bytes = zeroize::Zeroizing::new(
            std::fs::read(&path).with_context(|| format!("read {}", path.display()))?,
        );
        let len = bytes.len();
        Ok(zeroize::Zeroizing::new(
            <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| {
                anyhow::anyhow!(
                    "{} is {len} bytes, not the 32 a seed must be",
                    path.display()
                )
            })?,
        ))
    };

    let ed_seed = read32(portable_ed_seed_name(alias))?;
    // The PQC half is REQUIRED here, not best-effort. An authorizer that can only
    // sign classically cannot produce the hybrid signature a federation-tier row
    // needs, so accepting one would enrol a device under an identity that cannot
    // actually act — the "optional half" shape this substrate has paid for
    // repeatedly.
    let ml_seed = read32(portable_mldsa_seed_name(alias)).with_context(|| {
        format!(
            "the post-quantum half of {alias:?} is not in this folder — an identity missing it \
             cannot sign a federation row, so it cannot authorize enrolling a device either. \
             Copy the WHOLE keyset folder from the source device"
        )
    })?;

    let build = || -> Result<HybridSigningIdentity> {
        let ed = Ed25519Signer::from_seed(&*ed_seed)
            .map_err(|e| anyhow::anyhow!("build ed25519 signer from seed: {e}"))?;
        let mldsa = MlDsa65Signer::from_seed(&*ml_seed)
            .map_err(|e| anyhow::anyhow!("build ml-dsa-65 signer from seed: {e}"))?;
        let ed_pub = ed
            .public_key()
            .map_err(|e| anyhow::anyhow!("read ed25519 pubkey: {e}"))?;
        // The key_id is derived from the ALIAS + pubkey, exactly as the mint did,
        // so this resolves the SAME identity the keyset was minted as.
        let key_id = fedcode::derive_key_id(alias, &ed_pub);
        Ok(HybridSigningIdentity::new(key_id, ed, mldsa))
    };
    // Both seeds are `Zeroizing`, so they wipe when this function returns —
    // whichever way it returns. This used to call `.zeroize()` on both AFTER
    // `build()`, which covers only the paths that reach that line: the `?` on the
    // ml_seed read above already skipped the ed_seed wipe.
    build()
}

/// **A portable keyset as the owner's signer, read in place and never kept.**
///
/// Reads `<alias>.ed25519.seed` and `<alias>.mldsa65.seed` (32 raw bytes each)
/// from `dir`, for example an operator's removable medium, and builds the same
/// composite signer [`hardware_user_local_signer`] returns for a home's own
/// key. Nothing is written to `dir` or anywhere else, nothing is sealed, and
/// the seeds are wiped when this returns. `ciris-server claim --owner-key-dir`
/// uses it so an owner can claim a node without first installing their key
/// into a home.
pub async fn portable_owner_local_signer(
    dir: &std::path::Path,
    alias: &str,
) -> Result<crate::gone::persist::prelude::LocalSigner> {
    let read32 = |name: String| -> Result<zeroize::Zeroizing<[u8; 32]>> {
        let path = dir.join(&name);
        let bytes = zeroize::Zeroizing::new(
            std::fs::read(&path).with_context(|| format!("read {}", path.display()))?,
        );
        let len = bytes.len();
        Ok(zeroize::Zeroizing::new(<[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| {
            anyhow::anyhow!("{} is {len} bytes, not the 32 a seed must be", path.display())
        })?))
    };
    let ed_seed = read32(portable_ed_seed_name(alias))?;
    let ml_seed = read32(portable_mldsa_seed_name(alias)).with_context(|| {
        format!("the ML-DSA-65 half of {alias:?} is not in {}: an owner binding needs both halves", dir.display())
    })?;
    let ed = ciris_keyring::Ed25519SoftwareSigner::from_bytes(&*ed_seed, alias.to_owned())
        .map_err(|e| anyhow::anyhow!("build the Ed25519 half from its seed: {e}"))?;
    let pqc_key_id = format!("{alias}-pqc");
    let ml = ciris_keyring::MlDsa65SoftwareSigner::from_seed_bytes(&*ml_seed, pqc_key_id.clone())
        .map_err(|e| anyhow::anyhow!("build the ML-DSA-65 half from its seed: {e}"))?;
    let classical: Arc<dyn HardwareSigner> = Arc::new(ed);
    let ed_pub = classical
        .public_key()
        .await
        .map_err(|e| anyhow::anyhow!("read the Ed25519 public key: {e}"))?;
    let derived_key_id = fedcode::derive_key_id(alias, &ed_pub);
    let pqc: Arc<dyn PqcSigner> = Arc::new(ml);
    crate::gone::persist::prelude::LocalSigner::from_hardware_parts(
        classical,
        derived_key_id,
        Some(pqc),
        Some(pqc_key_id),
    )
    .await
    .map_err(|e| anyhow::anyhow!("compose the owner signer from the portable keyset: {e}"))
}

/// Discover the portable keyset's **alias** in `dir` by its `<alias>.ed25519.seed`
/// file. Errors if none / more than one (ambiguous). The alias is what the install
/// + re-open key on (re-opening under it reproduces the occurrence `key_id`).
pub fn find_portable_alias(dir: &std::path::Path) -> Result<String> {
    let mut found: Vec<String> = Vec::new();
    let entries = std::fs::read_dir(dir).with_context(|| format!("read {}", dir.display()))?;
    for entry in entries.flatten() {
        if let Some(name) = entry.file_name().to_str() {
            if let Some(stem) = name.strip_suffix(".ed25519.seed") {
                found.push(stem.to_string());
            }
        }
    }
    match found.len() {
        0 => anyhow::bail!(
            "no portable keyset found in {} — expected an <alias>.ed25519.seed file",
            dir.display()
        ),
        1 => Ok(found.remove(0)),
        _ => anyhow::bail!(
            "{} portable keysets found in {} — point source_dir at a folder with exactly one",
            found.len(),
            dir.display()
        ),
    }
}

/// Compose the minted USER identity into a persist
/// [`LocalSigner`](ciris_persist::prelude::LocalSigner) for `POST /v1/setup/
/// claim-remote`: the Ed25519 half stays hardware-custodied (signs through the
/// `HardwareSigner`), the ML-DSA-65 half is the sealed PQC signer. The resulting
/// signer's `sign_hybrid` is what `ownership::build_signed_owner_binding` uses.
///
/// `user_key_id` is the keystore ALIAS the identity's seed/seal are stored under
/// (`<keystore_alias>-user`) — the `derive_key_id` INPUT, not the wire id. The
/// returned signer's `key_id()` is the #247 DERIVED federation key_id
/// (`derive_key_id(<alias>, <ed_pub>)`), which is what the identity is RECORDED
/// under (see [`mint_user_identity`]) — so every `signer.key_id()` downstream
/// (the owner-binding attester, the age subject, the device-grant owner id) is
/// the correct registered federation id, while the Ed25519 seed + the sealed
/// ML-DSA-65 half are still re-opened under the stable alias (no re-key).
pub async fn hardware_user_local_signer(
    backend: UserIdentityBackend,
    user_key_id: &str,
    seed_dir: PathBuf,
) -> Result<crate::gone::persist::prelude::LocalSigner> {
    let parts = user_signer_parts(backend, user_key_id, seed_dir).await?;
    // key_id = the DERIVED federation id; the Ed25519/ML-DSA blobs stay under the
    // alias (opened above). `signer.key_id()` is therefore the registered wire id.
    crate::gone::persist::prelude::LocalSigner::from_hardware_parts(
        parts.classical,
        parts.derived_key_id,
        Some(parts.pqc),
        Some(parts.pqc_key_id),
    )
    .await
    .map_err(|e| anyhow::anyhow!("compose hardware-backed user LocalSigner: {e}"))
}

/// The SAME identity as [`hardware_user_local_signer`], as edge's signer type.
///
/// Edge's chat plane signs with `ciris_edge::identity::LocalSigner`; persist's is
/// a different type that keeps its classical half private, so one cannot be
/// converted into the other. Both are therefore built from ONE set of parts
/// ([`user_signer_parts`]) rather than assembled twice — two constructions of
/// "the owner's signer" could drift on the key_id, and a chat row signed under a
/// key that is not the one the directory registered is refused at every peer with
/// nothing local to see.
pub async fn hardware_user_edge_signer(
    backend: UserIdentityBackend,
    user_key_id: &str,
    seed_dir: PathBuf,
) -> Result<crate::gone::edge::identity::LocalSigner> {
    let parts = user_signer_parts(backend, user_key_id, seed_dir).await?;
    Ok(edge_signer_from(parts))
}

/// The owner's persist signer NAMED BY ALIAS, for the one door that compares
/// `derived_key_id()` to the registered identity: persist's `self_at_login`
/// (`signer.derived_key_id() != identity_key_id` ⇒ `CustodyIsNotTheActor`).
///
/// [`hardware_user_local_signer`] hands `from_hardware_parts` the DERIVED id,
/// so that signer's `derived_key_id()` is `<alias>-<fp>-<fp>` (CIRISServer#597
/// §4); every existing caller reads `key_id()` and is self-consistent. This
/// variant hands it the ALIAS, so `derived_key_id()` is the registered
/// `<alias>-<fp>` — asserted against the parts' own derivation before it is
/// returned. Use it ONLY where persist checks the derived id.
pub async fn hardware_user_login_signer(
    backend: UserIdentityBackend,
    alias: &str,
    seed_dir: PathBuf,
) -> Result<crate::gone::persist::prelude::LocalSigner> {
    let parts = user_signer_parts(backend, alias, seed_dir).await?;
    let expected = parts.derived_key_id.clone();
    let signer = crate::gone::persist::prelude::LocalSigner::from_hardware_parts(
        parts.classical,
        alias.to_string(),
        Some(parts.pqc),
        Some(parts.pqc_key_id),
    )
    .await
    .map_err(|e| anyhow::anyhow!("compose alias-named user LocalSigner: {e}"))?;
    if signer.derived_key_id() != expected {
        anyhow::bail!(
            "alias-named user signer derives {:?}, the mint recorded {expected:?} — refusing \
             to run a login ceremony as an identity the directory does not know",
            signer.derived_key_id()
        );
    }
    Ok(signer)
}

/// BOTH signer types for one identity, from ONE open of the hardware.
///
/// The capsule needs both — persist's to sign bytes a caller canonicalized,
/// edge's to sign a row edge composes — and they must be the same identity. Two
/// separate calls would open the backend twice and, worse, could disagree on the
/// derived key_id if a mint raced between them; from one `UserSignerParts` they
/// cannot.
pub async fn hardware_user_signers(
    backend: UserIdentityBackend,
    user_key_id: &str,
    seed_dir: PathBuf,
) -> Result<(
    crate::gone::persist::prelude::LocalSigner,
    crate::gone::edge::identity::LocalSigner,
)> {
    let parts = user_signer_parts(backend, user_key_id, seed_dir).await?;
    let edge = edge_signer_from(UserSignerParts {
        classical: Arc::clone(&parts.classical),
        pqc: Arc::clone(&parts.pqc),
        derived_key_id: parts.derived_key_id.clone(),
        pqc_key_id: parts.pqc_key_id.clone(),
    });
    let persist = crate::gone::persist::prelude::LocalSigner::from_hardware_parts(
        parts.classical,
        parts.derived_key_id,
        Some(parts.pqc),
        Some(parts.pqc_key_id),
    )
    .await
    .map_err(|e| anyhow::anyhow!("compose hardware-backed user LocalSigner: {e}"))?;
    Ok((persist, edge))
}

/// The owner's identity keyed for persist's **crossing** verbs, which derive.
///
/// Server's ordinary user signer ([`hardware_user_local_signer`]) carries the
/// DERIVED federation id in `key_id`, because [`crate::attest::emit`] — the one
/// door — binds `signer.key_id()` to `attesting_key_id` verbatim and deliberately
/// does NOT use `Engine::emit_attestation`, which would double-derive it. See
/// `auth::ownership::emit_steward_binding` for that contract.
///
/// persist v39's `enter_mesh` / `widen_audience` are the FIRST persist entry
/// points server must call holding a USER signer, and they take the other side:
/// `custody_for` accepts an actor only when `signer.derived_key_id()` equals the
/// row's `attesting_key_id` (persist `engine.rs:3580`). A signer built for the
/// emit door can never satisfy it — it derives a second time and refuses with
/// `CustodyIsNotTheActor { scrub_key_id: "<id>-<fp>-<fp>" }`.
///
/// One `LocalSigner` cannot serve both: `key_id()` returns the field verbatim and
/// `derived_key_id()` always derives FROM it, so the field is either the input or
/// the output, never both. This returns the same hardware-custodied material
/// keyed the other way — `key_id` = the ALIAS — so `derived_key_id()` lands on the
/// registered id. It is the convention `compose::substrate_persist_signer`
/// already uses for the NODE. Use it ONLY to sign a crossing; anything that reads
/// `key_id()` wants [`hardware_user_local_signer`].
pub async fn hardware_user_crossing_signer(
    backend: UserIdentityBackend,
    user_key_id: &str,
    seed_dir: PathBuf,
) -> Result<crate::gone::persist::prelude::LocalSigner> {
    let parts = user_signer_parts(backend, user_key_id, seed_dir).await?;
    crate::gone::persist::prelude::LocalSigner::from_hardware_parts(
        parts.classical,
        // The ALIAS — the derive INPUT, not the wire id.
        user_key_id.to_string(),
        Some(parts.pqc),
        Some(parts.pqc_key_id),
    )
    .await
    .map_err(|e| anyhow::anyhow!("compose crossing-keyed user LocalSigner: {e}"))
}

/// 0.6: edge 47 has no signer type of its own (`ciris_edge::identity::LocalSigner`
/// is gone; room rows are signed by persist's signer through `rooms::Writer`).
/// The capsule's edge half is the rev 1 placeholder, carrying nothing; it was
/// a `todo!` that panicked every owner-signed HTTP write (found in rev 9, the
/// first rev whose claim reached those routes).
fn edge_signer_from(_parts: UserSignerParts) -> crate::gone::edge::identity::LocalSigner {
    crate::gone::edge::identity::LocalSigner
}

/// The opened halves of a user identity, before either signer type wraps them.
struct UserSignerParts {
    classical: Arc<dyn HardwareSigner>,
    pqc: Arc<dyn PqcSigner>,
    /// The #247 DERIVED federation key_id — what the identity is REGISTERED
    /// under, and therefore what every row it signs must be attested under.
    derived_key_id: String,
    pqc_key_id: String,
}

async fn user_signer_parts(
    backend: UserIdentityBackend,
    user_key_id: &str,
    seed_dir: PathBuf,
) -> Result<UserSignerParts> {
    let cfg = user_identity_config(&backend, user_key_id, seed_dir);
    let hw = open_user_signer(&backend, &cfg, false)?;
    // Derive the recorded federation key_id from the alias + the opened pubkey
    // (the value mint recorded the identity under).
    let ed_pub = hw
        .public_key()
        .await
        .map_err(|e| anyhow::anyhow!("read user Ed25519 pubkey for key_id derivation: {e}"))?;
    let derived_key_id = crate::gone::verify::fedcode::derive_key_id(user_key_id, &ed_pub);
    let classical: Arc<dyn HardwareSigner> = Arc::from(hw);

    // The ML-DSA-65 half + the Ed25519 seed were sealed/stored under the ALIAS
    // (`seal_alias` at mint time); re-open under the alias.
    let pqc = crate::key_tier::mldsa65_open_existing(
        user_key_id,
        &sealed_keys_dir_for(&cfg.seed_dir, user_key_id),
    )
    .map_err(|e| anyhow::anyhow!("re-open sealed ML-DSA-65 half for the user signer: {e}"))?;
    let pqc: Arc<dyn PqcSigner> = Arc::from(pqc);
    let pqc_key_id = format!("{user_key_id}-pqc");

    Ok(UserSignerParts {
        classical,
        pqc,
        derived_key_id,
        pqc_key_id,
    })
}

/// Open the holder's **already-provisioned** YubiKey PIV Ed25519 key as a
/// [`HardwareSigner`] (no provisioning — the holder did the FIPS / `ykman` prep
/// out of band; we only DETECT + USE the slot-9c key). Reuses the SAME PKCS#11
/// machinery [`mint_user_identity`] uses ([`open_user_signer`] →
/// [`get_user_identity_signer`]), so the accord-holder provisioning flow does
/// not reinvent the token open.
///
/// `provision` is forced `false`: a missing key is a plain error (the prep was
/// not done), never a silent generate — generating the accord-holder's classical
/// half is the holder's deliberate out-of-band FIPS ceremony, not the node's.
///
/// Gated behind the `pkcs11` cargo feature: without it `ciris-keyring`'s
/// `Pkcs11` backend honestly returns `NotSupported`, which surfaces here as a
/// clear open error (the caller maps it to a NotSupported response).
pub fn open_yubikey_ed25519_signer(opts: Pkcs11Options) -> Result<Box<dyn HardwareSigner>> {
    let backend = UserIdentityBackend::Pkcs11(Pkcs11Options {
        provision: false,
        ..opts
    });
    // The PKCS#11 user-identity config keys the signer open. The accord-holder
    // Ed25519 lives in the PIV slot directly (no seed_dir blob is read for the
    // YubiKey backend), so a throwaway seed_dir is fine.
    let cfg = user_identity_config(&backend, "accord-holder", std::env::temp_dir());
    open_user_signer(&backend, &cfg, false)
}

/// Provision an Ed25519 key + self-signed cert in a YubiKey PIV slot via
/// `ykman` (PIV slot policy + the slot cert are PIV-applet operations, NOT
/// PKCS#11). `ykman` inherits the terminal, so it prompts for the PIN and the
/// cert step requires a physical touch. Mirrors the `ciris-verify` CLI flow.
fn provision_piv_via_ykman(opts: &Pkcs11Options) -> Result<()> {
    let pub_tmp = std::env::temp_dir().join(format!("ciris_user_piv_{}_pub.pem", opts.piv_slot));
    let pub_path = pub_tmp.to_string_lossy().into_owned();

    tracing::info!(
        slot = %opts.piv_slot,
        touch_policy = %opts.touch_policy,
        pin_policy = %opts.pin_policy,
        "provisioning Ed25519 in the YubiKey PIV slot via ykman…"
    );
    run_ykman(&[
        "piv",
        "keys",
        "generate",
        "--algorithm",
        "ED25519",
        "--pin-policy",
        &opts.pin_policy,
        "--touch-policy",
        &opts.touch_policy,
        "-m",
        &opts.management_key,
        &opts.piv_slot,
        &pub_path,
    ])?;

    tracing::info!("generating the PIV slot certificate — enter your PIN and TAP the YubiKey…");
    run_ykman(&[
        "piv",
        "certificates",
        "generate",
        "--subject",
        "CN=ciris-federation-user",
        "-m",
        &opts.management_key,
        &opts.piv_slot,
        &pub_path,
    ])?;

    let _ = std::fs::remove_file(&pub_tmp);
    Ok(())
}

fn run_ykman(args: &[&str]) -> Result<()> {
    let status = std::process::Command::new("ykman")
        .args(args)
        .status()
        .map_err(|e| {
            anyhow::anyhow!("could not run `ykman` (is yubikey-manager installed?): {e}")
        })?;
    if !status.success() {
        anyhow::bail!(
            "`ykman {}` failed (exit {:?})",
            args.join(" "),
            status.code()
        );
    }
    Ok(())
}

// ─── POST /v1/self/identity (provision/ensure the local USER identity) ───────

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use crate::gone::persist::prelude::Engine;
use serde::Deserialize;

use crate::auth::roles::{Permission, UserRole};
use crate::auth::session::{resolve_bearer, SessionCaller};

/// State for `POST /v1/self/identity` — the local node's federation-ID wizard
/// backend (CIRISServer#21).
#[derive(Clone)]
struct SelfIdentityState {
    engine: Arc<Engine>,
    /// The node's **KEYSTORE ALIAS** — the raw `--key-id` label, NOT a
    /// federation key id.
    ///
    /// # Why this one is not resolved from the engine (CIRISServer#372 Level 2)
    ///
    /// Every other self-identity threader on this node was converted to ask
    /// `Engine::local_derived_key_id()`. This one is deliberately left, because
    /// it is a **different axis**: it names a keystore BLOB
    /// (`<alias>-user`), which is the input to `derive_key_id`, not its
    /// output. `compose` passes `cfg.keystore_alias` for exactly this reason —
    /// "pass the RAW label so the minted blob matches what
    /// `user_identity_signer` re-opens". Deriving here would mint the user's
    /// keyset under `<label>-<fingerprint>-user` and the re-open would never
    /// find it.
    ///
    /// It was previously called `node_key_id`, which is precisely the
    /// one-name-two-axes spelling this issue exists to remove; the field now
    /// says which axis it is on.
    keystore_alias: String,
    /// The per-user seed dir (distinct from the node steward's identity dir).
    seed_dir: PathBuf,
}

/// `POST /v1/self/identity` request — the federation-ID wizard's inputs.
#[derive(Debug, Default, Deserialize)]
struct SelfIdentityRequest {
    /// Custody backend: `pkcs11` (YubiKey) | `platform-sealed` | `software`.
    /// Defaults to `platform-sealed` (best platform hardware, software fallback).
    #[serde(default)]
    backend: Option<String>,
    /// The human's display name → the FSD-002 `label-fingerprint` key_id.
    #[serde(default)]
    label: Option<String>,
    /// The user-identity alias (defaults to `<keystore_alias>-user`).
    #[serde(default)]
    key_id: Option<String>,
    /// For the `pkcs11` backend: provision an empty PIV slot via `ykman`.
    #[serde(default)]
    provision: bool,
    /// For the `pkcs11` backend: the PIV slot (default `9c`).
    #[serde(default)]
    piv_slot: Option<String>,
}

fn http_err(code: StatusCode, msg: impl Into<String>) -> Response {
    (code, Json(serde_json::json!({ "error": msg.into() }))).into_response()
}

/// Owner/operator gate — provisioning the responsible-user identity on a node is
/// an apex act, gated on SYSTEM_ADMIN + FullAccess (same as claim-remote).
async fn require_owner(engine: &Engine, headers: &HeaderMap) -> Result<SessionCaller, Response> {
    let token = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::trim);
    let Some(token) = token else {
        return Err(http_err(
            StatusCode::UNAUTHORIZED,
            "missing bearer session token",
        ));
    };
    match resolve_bearer(engine, token).await {
        Ok(Some(caller))
            if caller.role == UserRole::SystemAdmin
                && caller.permissions.contains(&Permission::FullAccess) =>
        {
            Ok(caller)
        }
        Ok(Some(_)) => Err(http_err(
            StatusCode::FORBIDDEN,
            "provisioning the user identity requires the owner (SYSTEM_ADMIN) role",
        )),
        Ok(None) => Err(http_err(
            StatusCode::UNAUTHORIZED,
            "invalid or expired session",
        )),
        Err(e) => Err(http_err(
            StatusCode::SERVICE_UNAVAILABLE,
            format!("store: {e}"),
        )),
    }
}

// The Err arm is an axum `Response` (the error body); that asymmetry trips
// `result_large_err`, but a handler helper returning a ready Response is the
// idiomatic axum shape (mirrors `require_owner`).
#[allow(clippy::result_large_err)]
fn parse_backend(req: &SelfIdentityRequest) -> Result<UserIdentityBackend, Response> {
    match req.backend.as_deref().unwrap_or("platform-sealed") {
        "software" => Ok(UserIdentityBackend::Software),
        "platform-sealed" | "platform_sealed" => Ok(UserIdentityBackend::PlatformSealed),
        "pkcs11" | "yubikey" => {
            let mut opts = Pkcs11Options {
                provision: req.provision,
                ..Pkcs11Options::default()
            };
            if let Some(slot) = &req.piv_slot {
                opts.piv_slot = slot.clone();
            }
            Ok(UserIdentityBackend::Pkcs11(opts))
        }
        other => Err(http_err(
            StatusCode::BAD_REQUEST,
            format!("unknown backend {other:?} — use pkcs11 | platform-sealed | software"),
        )),
    }
}

/// Slugify a human label into a `key_id`-safe alias (`[a-z0-9-]`, collapsed
/// dashes, trimmed) — the `derive_key_id` input + the keystore/seed filename stem,
/// so the user's chosen name yields a clean `<alias>-<fp>` fed-ID. Empty when the
/// label has no usable chars (caller falls back to `<node>-user`).
fn slug_alias(label: &str) -> String {
    let mut out = String::with_capacity(label.len());
    let mut last_dash = false;
    for c in label.trim().chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
    }
    out.trim_end_matches('-').to_string()
}

async fn self_identity_handler(
    State(st): State<SelfIdentityState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    // Apex act — owner-gated ONCE the node is owned. During first-run (no ROOT
    // yet) there is no owner to authenticate as, and minting the founder's fed-ID
    // is itself part of becoming the owner, so the gate opens (the route is also
    // loopback-only via the setup-route guard). Mirrors the agent's
    // require_setup_mode: open during first-run, owner-gated after.
    if !crate::auth::bootstrap::is_first_run(&st.engine).await {
        if let Err(resp) = require_owner(&st.engine, &headers).await {
            return resp;
        }
    } else {
        tracing::info!("self-identity: first-run (no ROOT) — minting fed-ID without an owner session (loopback-only)");
    }
    let req: SelfIdentityRequest = if body.is_empty() {
        SelfIdentityRequest::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(r) => r,
            Err(e) => return http_err(StatusCode::BAD_REQUEST, format!("bad request: {e}")),
        }
    };

    let backend = match parse_backend(&req) {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    // The user's CHOSEN NAME drives their fed-ID key_id (CIRISServer 0.5.59): the
    // alias (the `derive_key_id` input → `<alias>-<fp>`) is the slug of the label
    // the wizard sent (e.g. "eric-moore-v1" → key_id `eric-moore-v1-<fp>`). An
    // explicit `key_id` in the request still wins; only when NEITHER is given do we
    // fall back to the node-derived `<keystore_alias>-user`. (Before this, the name went
    // ONLY into the fedcode alias_hint and every identity became `<node>-user-<fp>`.)
    let alias = req
        .key_id
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            req.label
                .as_deref()
                .map(slug_alias)
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| format!("{}-user", st.keystore_alias));

    // 0.6 rev 17 (found by the claimed-node route sweep): a mint under an alias
    // this home already holds a key for REPLACED that key, so an owner's
    // second `POST /v1/self/identity` with no label re-minted the owner's own
    // key (platform-sealed, a new seed) and the owner could never sign or log
    // in again. A held alias is refused by name; nothing is written.
    if read_user_backend_marker(&st.seed_dir, &alias).is_some()
        || st.seed_dir.join(format!("{alias}.ed25519.seed")).exists()
    {
        // What is held, so a wizard rerun can say which key would sign
        // (Client 12-05): the label, its custody, its key id when it can be
        // read without touching a hardware token, and whether it is the
        // alias a claim signs with (`active_user_alias`).
        let marker = read_user_backend_marker(&st.seed_dir, &alias);
        let backend = marker.clone().unwrap_or_else(|| "software".to_owned());
        let active = crate::active_user_alias(&st.seed_dir, &format!("{}-user", st.keystore_alias)) == alias;
        let opened = match backend.as_str() {
            "software" => Some(UserIdentityBackend::Software),
            "platform-sealed" | "platform_sealed" => Some(UserIdentityBackend::PlatformSealed),
            _ => None,
        };
        let key_id = match opened {
            Some(b) => match hardware_user_local_signer(b, &alias, st.seed_dir.clone()).await {
                Ok(sg) => crate::auth::ownership::person_key_of(&sg).await.ok().map(|(k, _)| k),
                Err(_) => None,
            },
            None => None,
        };
        let text = "This home already has a key with that name. Choose another label.";
        tracing::info!(alias = %alias, backend = %backend, active, "self identity: the alias is held (nothing written)");
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "error": text,
                "reason_id": "self_identity.alias_held",
                "detail": alias,
                "held": { "alias": alias, "backend": backend, "key_id": key_id, "active": active },
            })),
        )
            .into_response();
    }

    if let Err(e) = std::fs::create_dir_all(&st.seed_dir) {
        return http_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("create user seed dir: {e}"),
        );
    }

    // Custody ladder (the operator's stated priority): YubiKey (if available AND
    // selected) → TPM/Secure-Enclave (if available) → software (last resort). A
    // rung whose hardware can't be opened (e.g. pkcs11 selected but no token →
    // libykcs11 missing) falls to the NEXT rung instead of 500-ing the mint. The
    // signer open is the FIRST effectful step of mint_user_identity, so a failed
    // rung leaves no partial state and the next rung mints cleanly. The marker +
    // active-alias are written for whichever rung actually succeeded.
    let ladder = backend_ladder(backend);
    let mut last_err: Option<anyhow::Error> = None;
    for (rung, b) in ladder.into_iter().enumerate() {
        let backend_label = b.label();
        // THE OWNER'S OWN MINT — the fed-ID wizard. Adopting is the point: the
        // user minted under a name of their choosing and everything downstream
        // must resolve to it rather than to `<node>-user`.
        match mint_user_identity(
            b.clone(),
            &alias,
            req.label.as_deref(),
            st.seed_dir.clone(),
            ActiveAlias::Adopt,
        )
        .await
        {
            Ok(mut minted) => {
                // 0.6 (persist v62): the person's identity is their composite
                // key's identity-ref, and its self-signed `key:record` (the
                // founding row of the person's self roster) is drafted by
                // persist and signed here with the person's key.
                let person = match hardware_user_local_signer(b, &alias, st.seed_dir.clone()).await
                {
                    Ok(s) => s,
                    Err(e) => {
                        return http_err(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            format!("re-open the minted identity: {e:#}"),
                        )
                    }
                };
                match crate::auth::ownership::ensure_person_key_record(&st.engine, &person).await {
                    Ok((iref, _)) => minted.key_id = iref,
                    Err(e) => {
                        return http_err(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            format!("the person's key:record: {e}"),
                        )
                    }
                }
                if rung > 0 {
                    tracing::warn!(
                        actual = backend_label,
                        "custody fell back down the ladder — the requested hardware was unavailable"
                    );
                }
                // The custody marker and the active_user_alias pointer are
                // written by `mint_user_identity` itself now — they describe the
                // mint, not this route, and every other caller needs them just as
                // much. This route had the only copies, which is why an identity
                // minted by the CLI could never be re-opened.
                return (
                    StatusCode::OK,
                    Json(serde_json::json!({
                        "key_id": minted.key_id,
                        "fedcode": minted.fedcode,
                        "identity_type": minted.identity_type,
                        "pubkey_ed25519_base64": minted.pubkey_ed25519_base64,
                        "pubkey_ml_dsa_65_base64": minted.pubkey_ml_dsa_65_base64,
                        "hardware_type": minted.hardware_type,
                    })),
                )
                    .into_response();
            }
            Err(e) => {
                tracing::warn!(backend = backend_label, error = %e,
                    "custody rung failed to open; trying the next rung down the ladder");
                last_err = Some(e);
            }
        }
    }
    http_err(
        StatusCode::INTERNAL_SERVER_ERROR,
        format!(
            "mint user identity (every custody rung failed): {}",
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "no backend available".into())
        ),
    )
}

/// The descending custody ladder for a requested backend (operator priority:
/// YubiKey if selected → platform-sealed (TPM/SE, keychain fallback) → software).
/// An explicit `software` request stays software — it is already the last resort.
fn backend_ladder(requested: UserIdentityBackend) -> Vec<UserIdentityBackend> {
    match requested {
        UserIdentityBackend::Pkcs11(_) => vec![
            requested,
            UserIdentityBackend::PlatformSealed,
            UserIdentityBackend::Software,
        ],
        UserIdentityBackend::PlatformSealed => {
            vec![
                UserIdentityBackend::PlatformSealed,
                UserIdentityBackend::Software,
            ]
        }
        UserIdentityBackend::Software => vec![UserIdentityBackend::Software],
    }
}

/// Path of the per-user-identity custody marker (`<seed_dir>/<alias>.backend`).
fn user_backend_marker_path(seed_dir: &std::path::Path, alias: &str) -> PathBuf {
    seed_dir.join(format!("{alias}.backend"))
}

/// Record which custody backend minted the user identity (best-effort; a failure
/// to write only degrades claim-remote signer resolution, never the mint itself).
fn write_user_backend_marker(seed_dir: &std::path::Path, alias: &str, backend_label: &str) {
    if let Err(e) = write_user_backend_marker_strict(seed_dir, alias, backend_label) {
        tracing::warn!(error = %format!("{e:#}"), "could not write user backend marker");
    }
}

/// The same write, as a FAILURE.
///
/// Best-effort is right where the marker only records what the default already
/// is — a lost write leaves the re-open asking for `Software` and finding the
/// software seed exactly where it left it. It is wrong on the sealing path,
/// where the raw seed is about to be deleted: there, a marker that did not land
/// means the next re-open asks for `Software`, finds nothing, and MINTS A FRESH
/// KEY under the same alias. The occurrence is registered, bound and active,
/// and it can never sign again. A failure the caller must see, not a warn.
fn write_user_backend_marker_strict(
    seed_dir: &std::path::Path,
    alias: &str,
    backend_label: &str,
) -> Result<()> {
    let path = user_backend_marker_path(seed_dir, alias);
    std::fs::write(&path, backend_label)
        .with_context(|| format!("write user backend marker {}", path.display()))
}

/// Read the recorded custody backend for the user identity, if any. Returns the
/// backend label written by [`write_user_backend_marker`] (e.g. `platform-sealed`).
pub(crate) fn read_user_backend_marker(seed_dir: &std::path::Path, alias: &str) -> Option<String> {
    std::fs::read_to_string(user_backend_marker_path(seed_dir, alias))
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

/// The `POST /v1/self/identity` router — provision/ensure the local node's USER
/// federation identity, returning `{ key_id, fedcode, identity_type, … }`.
/// Owner/operator-gated. Merge onto the read-API listener.
///
/// `keystore_alias` is the node's RAW keystore label (`cfg.keystore_alias`), not
/// a federation key id — see [`SelfIdentityState::keystore_alias`] for why this
/// surface is exempt from CIRISServer#372's derive-don't-thread rule.
pub fn router(engine: Arc<Engine>, keystore_alias: String, seed_dir: PathBuf) -> Router {
    let state = SelfIdentityState {
        engine,
        keystore_alias,
        seed_dir,
    };
    Router::new()
        .route(
            "/v1/self/identity",
            axum::routing::post(self_identity_handler).get(self_identity_probe),
        )
        // Read-only probe; no state needed (it answers about a path, not about
        // this node's identity).
        .route(
            "/v1/self/identity/inspect",
            axum::routing::post(inspect_handler),
        )
        .with_state(state)
}

/// `GET /v1/self/identity` — which node answers here: the public `node` block
/// every health route serves (`node_identity::wire_json`) and its `key_id` at
/// the top. 0.6 rev 20: the agent's fold probes `GET /v1/self/identity` and
/// `GET /v1/health` and requires its node's key id in the answer before it
/// reuses a node already listening (CIRISAgent `node_fold.py`); this answered
/// 405 before. Unauthenticated, like `/v1/health`: it says no more than that.
async fn self_identity_probe() -> axum::response::Response {
    use axum::response::IntoResponse as _;
    let node = crate::node_identity::wire_json();
    axum::Json(serde_json::json!({ "key_id": node["key_id"].clone(), "node": node })).into_response()
}

// ─── Inspect a folder BEFORE importing from it (CIRISServer#404) ────────────

/// What a folder holds, as the importer itself sees it.
///
/// # Why the node answers this and not the app
///
/// "Is there a keyset here" has exactly one correct answer: the one
/// [`find_portable_alias`] and [`install_portable_software_keyset`] will act on.
/// A second implementation in Kotlin — globbing for `*.seed` and hoping — is the
/// two-authors shape this codebase keeps paying for, and it fails in the worst
/// direction: the picker says "looks fine" and the import then refuses, or worse,
/// says nothing and the operator cannot tell an empty USB from a full one.
///
/// So the probe IS the importer's own discovery, run without importing.
///
/// # `importable` and `complete` are TWO questions
///
/// They were one boolean for about an hour, and that hour produced a false alarm
/// on a perfectly good identity. A PORTABLE SOURCE folder carries all three files
/// side by side; an INSTALLED destination carries only the Ed25519 seed and the
/// marker, because [`install_portable_software_keyset`] RE-SEALS the ML-DSA-65
/// half into `keys_dir()` rather than copying it. Judge the second by the first's
/// rule and every correctly-installed identity reads as broken — a false alarm on
/// precisely the state the importer produces.
///
/// So:
/// - [`Self::importable`] answers *"will the import proceed?"*, and it matches
///   what the importer does — including on a half keyset, which it accepts.
/// - [`Self::complete`] answers *"will the result be able to sign a federation
///   row on a NEW device?"*, which is the question a source folder is really
///   being asked.
///
/// A caller that wants one boolean must choose which; there isn't one that means
/// both.
#[derive(Debug, serde::Serialize)]
pub struct KeysetInspection {
    /// The folder inspected, echoed back (the app may be showing several).
    pub dir: String,
    /// `true` iff [`install_portable_software_keyset`] would proceed on this
    /// folder. It does NOT imply the result can sign post-quantum — see
    /// [`Self::complete`].
    pub importable: bool,
    /// `true` iff the PQC half travels WITH this folder, so importing it onto a
    /// device that has never held this identity yields one that can author a
    /// federation-tier row.
    ///
    /// `false` on a folder carrying only the classical half. That is not
    /// necessarily a fault — an INSTALLED identity looks exactly like this, with
    /// its PQC half sealed in `keys_dir()` — which is why this is reported beside
    /// [`Self::importable`] rather than instead of it.
    pub complete: bool,
    /// The discovered alias, when exactly one keyset is present.
    pub alias: Option<String>,
    /// Which of the three conventional files are present, by NAME only — no
    /// private bytes, no sizes that could narrow a key, ever leave the node.
    pub files_present: Vec<String>,
    /// The conventional files not found in this folder.
    pub files_missing: Vec<String>,
    /// A sentence for the operator. Present whether or not [`Self::importable`],
    /// because "this folder is fine" is as useful to show as why it is not.
    pub detail: String,
}

#[derive(Debug, serde::Deserialize)]
pub struct InspectRequest {
    /// Absolute path to inspect.
    pub dir: String,
}

/// `POST /v1/self/identity/inspect` — **does this folder hold a portable keyset?**
///
/// Read-only and side-effect free: it discovers, it does not install. Loopback-
/// gated like the rest of the setup surface, because it takes a local filesystem
/// path and reports what is at it.
async fn inspect_handler(Json(req): Json<InspectRequest>) -> Response {
    let dir = PathBuf::from(req.dir.trim());
    let shown = dir.display().to_string();

    if !dir.is_dir() {
        return Json(KeysetInspection {
            dir: shown.clone(),
            importable: false,
            complete: false,
            alias: None,
            files_present: Vec::new(),
            files_missing: Vec::new(),
            detail: format!("{shown} is not a folder this node can read."),
        })
        .into_response();
    }

    // THE importer's own discovery — not a second opinion about it.
    let alias = match find_portable_alias(&dir) {
        Ok(a) => a,
        Err(e) => {
            return Json(KeysetInspection {
                dir: shown,
                importable: false,
                complete: false,
                alias: None,
                files_present: Vec::new(),
                files_missing: vec!["<alias>.ed25519.seed".to_string()],
                // `find_portable_alias` already distinguishes "none here" from
                // "several here", and those are different operator situations —
                // one is the wrong folder, the other is a folder holding two
                // identities. Carry its sentence rather than flattening both to
                // "invalid".
                detail: e.to_string(),
            })
            .into_response();
        }
    };

    let wanted = [
        portable_ed_seed_name(&alias),
        portable_mldsa_seed_name(&alias),
        portable_backend_marker_name(&alias),
    ];
    let (present, missing): (Vec<String>, Vec<String>) =
        wanted.iter().cloned().partition(|n| dir.join(n).is_file());

    // The Ed25519 seed is present by construction (it is what the alias was
    // matched on). The PQC half is the one that travels or does not — and since
    // `open_portable_identity_transiently` REQUIRES it to authorize with, its
    // absence makes the folder genuinely un-importable, not merely incomplete.
    //
    // These two must not drift: `importable` is a PREDICTION of what the import
    // will do, and a prediction the import contradicts is worse than no prediction
    // — the UI would enable a button that then fails. When the enrol path gained
    // the PQC requirement, this had to follow it.
    let complete = !missing.contains(&portable_mldsa_seed_name(&alias));
    let importable = complete;

    let detail = if complete {
        format!("Portable identity {alias:?} — Ed25519 + ML-DSA-65 both here. Ready to enrol.")
    } else {
        format!(
            "Found {alias:?}, but only its classical half is in this folder — no {}. Enrolling a \
             device needs BOTH halves: the keyset authorizes the binding by signing, and a \
             hybrid signature is not optional. Copy the whole keyset folder from the source \
             device. (An already-INSTALLED identity looks like this too — its post-quantum half \
             is sealed in the keystore rather than sitting beside the seed — so this folder may \
             be a destination rather than a source.)",
            portable_mldsa_seed_name(&alias),
        )
    };

    Json(KeysetInspection {
        dir: shown,
        importable,
        complete,
        alias: Some(alias),
        files_present: present,
        files_missing: missing,
        detail,
    })
    .into_response()
}

/// Sanity helper: does this fedcode decode to a USER identity with `key_id`?
/// Used by the test + a defensive check after minting.
pub fn fedcode_is_user(code: &str, key_id: &str) -> bool {
    matches!(
        fedcode::decode(code),
        Ok(fc) if fc.kind == fedcode::FedKind::User && fc.key_id == key_id
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_ykcs11_module_is_os_appropriate() {
        let module = default_ykcs11_module();
        let s = module.to_string_lossy();
        // The resolver must never hand back the WRONG-OS extension: a macOS box must
        // not fall back to a Linux `.so`, nor Linux to a `.dylib`/`.dll`. When no
        // install exists it returns the canonical per-OS default (a real, expected
        // path for THIS OS), which is exactly what the dlopen error should name.
        if cfg!(target_os = "macos") {
            assert!(s.ends_with(".dylib"), "macOS default must be a .dylib: {s}");
        } else if cfg!(target_os = "windows") {
            assert!(s.ends_with(".dll"), "Windows default must be a .dll: {s}");
        } else {
            assert!(s.ends_with(".so"), "Linux default must be a .so: {s}");
        }
    }

    /// Serialize tests that set the process-global CIRIS_HOME / CIRIS_DATA_DIR
    /// env (the verify outbox + seal root, and the software key dir).
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn tmp(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "ciris-server-userid-{tag}-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn mint_software_user_identity_yields_a_valid_usercode() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let home = tmp("home");
        let data = tmp("data");
        let seed = tmp("seed");
        std::env::set_var("CIRIS_HOME", &home);
        std::env::set_var("CIRIS_DATA_DIR", &data);

        let minted = mint_user_identity(
            UserIdentityBackend::Software,
            "ciris-user",
            Some("Test Founder"),
            seed.clone(),
            ActiveAlias::Adopt,
        )
        .await
        .expect("mint software user identity");

        assert_eq!(minted.identity_type, "user");
        // #247: the federation key_id is the DERIVED form `derive_key_id(<alias>,
        // <ed_pub>)` = `ciris-user-<fp>` (the alias is the seed/seal storage key,
        // not the wire id). The fedcode below decodes to exactly this derived id.
        assert!(
            minted.key_id.starts_with("ciris-user-") && minted.key_id.len() > "ciris-user-".len(),
            "expected a derived `ciris-user-<fp>` key_id, got {}",
            minted.key_id
        );
        // A valid usercode that decodes to FedKind::User + this key_id. It is a
        // V3 code since verify v14.2.0: the commitment to the ML-DSA-65 half
        // (CIRISVerify#272) rides the v3 tail, and it is what makes a code-admitted
        // key registrable as a hybrid — so a code minted here MUST carry it, and
        // it must be the digest of the very key the self-record registers.
        assert!(
            minted.fedcode.starts_with("CIRIS-V3-"),
            "a minted code carries the PQC commitment and is therefore v3; got {}",
            minted.fedcode
        );
        {
            use base64::Engine as _;
            use sha2::Digest as _;
            let decoded = crate::gone::verify::fedcode::decode(&minted.fedcode).expect("decode");
            let pqc = base64::engine::general_purpose::STANDARD
                .decode(&minted.pubkey_ml_dsa_65_base64)
                .expect("ml-dsa pubkey b64");
            assert_eq!(
                decoded.ml_dsa_65_pubkey_sha256.as_deref(),
                Some(hex::encode(sha2::Sha256::digest(&pqc)).as_str()),
                "the code's commitment must be sha256 of the registered ML-DSA-65 pubkey"
            );
            crate::gone::verify::fedcode::verify_pulled_ml_dsa_65_pubkey(&decoded, &pqc)
                .expect("the registered key satisfies the code's own commitment");
        }
        assert!(
            fedcode_is_user(&minted.fedcode, &minted.key_id),
            "fedcode {} did not decode to User/{}",
            minted.fedcode,
            minted.key_id
        );
        assert!(!minted.pubkey_ed25519_base64.is_empty());
        assert!(!minted.pubkey_ml_dsa_65_base64.is_empty());

        std::env::remove_var("CIRIS_HOME");
        std::env::remove_var("CIRIS_DATA_DIR");
        let _ = std::fs::remove_dir_all(&home);
        let _ = std::fs::remove_dir_all(&data);
        let _ = std::fs::remove_dir_all(&seed);
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn mint_platform_sealed_user_identity_yields_a_valid_usercode() {
        // PlatformSealed degrades to an encrypted-software seal when no TPM/SE is
        // present (CI), so it is exercisable here.
        let _g = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let home = tmp("ps-home");
        let data = tmp("ps-data");
        let seed = tmp("ps-seed");
        std::env::set_var("CIRIS_HOME", &home);
        std::env::set_var("CIRIS_DATA_DIR", &data);

        let minted = mint_user_identity(
            UserIdentityBackend::PlatformSealed,
            "ciris-user-sealed",
            Some("Sealed User"),
            seed.clone(),
            ActiveAlias::Adopt,
        )
        .await
        .expect("mint platform-sealed user identity");

        assert_eq!(minted.identity_type, "user");
        assert!(fedcode_is_user(&minted.fedcode, &minted.key_id));

        std::env::remove_var("CIRIS_HOME");
        std::env::remove_var("CIRIS_DATA_DIR");
        let _ = std::fs::remove_dir_all(&home);
        let _ = std::fs::remove_dir_all(&data);
        let _ = std::fs::remove_dir_all(&seed);
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn minted_identity_composes_a_usable_claim_remote_signer() {
        use crate::auth::ownership;

        let _g = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let home = tmp("cr-home");
        let data = tmp("cr-data");
        let seed = tmp("cr-seed");
        std::env::set_var("CIRIS_HOME", &home);
        std::env::set_var("CIRIS_DATA_DIR", &data);

        // Mint with an explicit key_id alias so the sealed ML-DSA half is keyed
        // by a stable id we can re-open the signer under.
        let minted = mint_user_identity(
            UserIdentityBackend::Software,
            "claim-remote-user",
            None,
            seed.clone(),
            ActiveAlias::Adopt,
        )
        .await
        .expect("mint user identity");

        // Compose the hardware-backed user LocalSigner (the claim-remote signer)
        // by re-opening under the keystore ALIAS (what prod callers pass), then
        // prove its key_id() is the DERIVED id mint recorded (#247 roundtrip) and
        // that it can hybrid-sign an owner-binding.
        let signer = hardware_user_local_signer(
            UserIdentityBackend::Software,
            "claim-remote-user",
            seed.clone(),
        )
        .await
        .expect("compose hardware-backed user signer");

        assert_eq!(
            signer.key_id(),
            minted.key_id,
            "re-open by alias reproduces the recorded derived key_id"
        );

        // 0.6: the owner binding is drafted by persist against an engine
        // (tests/claim_v62.rs drives it).

        std::env::remove_var("CIRIS_HOME");
        std::env::remove_var("CIRIS_DATA_DIR");
        let _ = std::fs::remove_dir_all(&home);
        let _ = std::fs::remove_dir_all(&data);
        let _ = std::fs::remove_dir_all(&seed);
    }

    /// 0.6 rev 17: `login` / `claim` with no `--backend` open an owner home made
    /// by `identity create --backend software` (the client saw "Key not found:
    /// ed25519.seed" from the platform-sealed default), by the home's marker and,
    /// with the marker gone, by its software seed; a home that says nothing
    /// falls back to platform-sealed.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn login_and_claim_open_a_software_owner_home_without_backend() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let home = tmp("cli-home");
        let data = tmp("cli-data");
        let seed = tmp("cli-seed");
        std::env::set_var("CIRIS_HOME", &home);
        std::env::set_var("CIRIS_DATA_DIR", &data);
        let minted = mint_user_identity(UserIdentityBackend::Software, "cli-owner", None, seed.clone(), ActiveAlias::Adopt)
            .await
            .expect("mint software owner");
        assert_eq!(crate::cli_entry::detect_owner_backend(&seed, "cli-owner"), Some("software"));
        let s = crate::cli_entry::open_owner_signer_for_cli(None, DEFAULT_PIV_SLOT, None, "cli-owner", seed.clone())
            .await
            .expect("no --backend opens the software owner key");
        assert_eq!(s.key_id(), minted.key_id);
        // The marker lost: the software seed at rest still names the backend.
        std::fs::remove_file(user_backend_marker_path(&seed, "cli-owner")).unwrap();
        assert!(seed.join("cli-owner.ed25519.seed").exists(), "the software mint's seed");
        assert_eq!(crate::cli_entry::detect_owner_backend(&seed, "cli-owner"), Some("software"));
        let s = crate::cli_entry::open_owner_signer_for_cli(None, DEFAULT_PIV_SLOT, None, "cli-owner", seed.clone())
            .await
            .expect("the seed alone names software");
        assert_eq!(s.key_id(), minted.key_id);
        // A home that records nothing.
        let empty = tmp("cli-empty");
        std::fs::create_dir_all(&empty).unwrap();
        assert_eq!(crate::cli_entry::detect_owner_backend(&empty, "cli-owner"), None);
        assert!(crate::cli_entry::SOFTWARE_HOME_NEEDS_FLAG.contains("pass --backend software"));
        for d in [&home, &data, &seed, &empty] {
            let _ = std::fs::remove_dir_all(d);
        }
    }
}
