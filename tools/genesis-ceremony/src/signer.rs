//! Who signs. Every statement of the ceremony is one composite
//! ML-DSA-65-Ed25519 signature (COSE alg -70100) by the key it is minted
//! under; the tool never holds a key it did not need, and never writes one out.
//!
//! [`CeremonySigner`] is the one seam between the ceremony and a key's
//! custody. Two signers: [`SoftwareSigner`] (dry-run test keys, and the
//! seed-file rehearsal of `sign-draft`), and [`TokenSigner`] (`pkcs11`
//! feature): an accord holder's Ed25519 half on its YubiKey, PIV slot 9c,
//! and its ML-DSA-65 half from removable media. `TokenSigner` signs
//! `sign-draft`; it states no custody, so it mints no genesis (`dry-run` and
//! `amend` still sign with software keys only).
//!
//! # The hardware signer
//!
//! A holder of the real ceremony keeps the Ed25519 half on a YubiKey 5 FIPS
//! (PIV slot 9c) and the ML-DSA-65 half `removable_offline` on separate
//! media (CC 4.2.3). [`TokenSigner`] implements [`CeremonySigner`] over
//! [`ciris_crypto::composite::SplitCompositeSigner`]:
//!
//! - `public_key`: `SplitCompositeSigner::new(mldsa_seed_from_offline_media,
//!   ed25519_public_read_from_slot_9c)`;
//! - `sign(msg)`: `split.sign(msg, |m_prime| pkcs11_ed25519_sign_9c(m_prime))`
//!   (the token signs the 127-byte representative `M'`; the split signer
//!   checks the token's half against the stated key before it returns);
//! - `custody`: `hardware_class` `YubiKey_5_FIPS`, `pq_custody`
//!   `removable_offline`, and the attestation chain exported FRESH from that
//!   holder's own token (9c leaf, f9, then the Yubico intermediates), leaf
//!   first.
//!
//! Nothing else in the tool changes for it: every step takes `&dyn
//! CeremonySigner`.

use ciris_crypto::composite::CompositePublicKey;
use ciris_verify_core::edition2::{identity_ref, thumbprint, Digest32};

/// The custody a holder's key record states (`attestation_evidence`, CC 4.2.2.1).
#[derive(Debug, Clone)]
pub struct Custody {
    /// `hardware_class` (the class the custody gate verifies is `YubiKey_5_FIPS`).
    pub hardware_class: String,
    /// `pq_custody`: a seated holder carries `removable_offline`.
    pub pq_custody: String,
    /// X.509 DER, leaf first.
    pub chain: Vec<Vec<u8>>,
}

/// A failed signature.
#[derive(Debug)]
pub struct SignError(pub String);

impl core::fmt::Display for SignError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SignError {}

/// One key of the ceremony, whatever holds it.
pub trait CeremonySigner {
    /// The composite public key.
    fn public_key(&self) -> &CompositePublicKey;

    /// The composite signature over `msg` (the COSE Sig_structure bytes):
    /// `mldsaSig || ed25519Sig`, 3373 bytes.
    ///
    /// # Errors
    /// The key's own failure.
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, SignError>;

    /// The custody evidence a holder's key record carries; `None` for a key
    /// that states none (a seat's node key).
    fn custody(&self) -> Option<Custody>;

    /// The key's thumbprint (its `kid`).
    fn kid(&self) -> Digest32 {
        thumbprint(self.public_key())
    }

    /// The key's identity reference (`iss`, `author`).
    fn identity_ref(&self) -> String {
        identity_ref(&self.kid())
    }
}

/// A software composite key: dry-run test keys only. Its seeds live in memory
/// for the run and are zeroed on drop; they are never written or printed.
pub struct SoftwareSigner {
    key: ciris_crypto::composite::CompositeSigningKey,
    custody: Option<Custody>,
}

impl SoftwareSigner {
    /// From the two seeds.
    #[must_use]
    pub fn from_seeds(mldsa_seed: &[u8; 32], ed25519_seed: &[u8; 32], custody: Option<Custody>) -> Self {
        Self {
            key: ciris_crypto::composite::CompositeSigningKey::from_seeds(mldsa_seed, ed25519_seed),
            custody,
        }
    }
}

impl CeremonySigner for SoftwareSigner {
    fn public_key(&self) -> &CompositePublicKey {
        self.key.public_key()
    }

    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, SignError> {
        self.key.sign(msg).map_err(|e| SignError(e.to_string()))
    }

    fn custody(&self) -> Option<Custody> {
        self.custody.clone()
    }
}

/// Read a 32-byte seed file: 32 raw bytes (as `ciris-build-sign generate-keys`
/// writes them) or 64 hex characters (the 11-21 genesis holders'
/// `GENESIS-2026-11-21/<holder>-mldsa65.seed`). The bytes are never printed;
/// the read buffer is zeroed.
///
/// # Errors
/// An unreadable file, or one in neither form (the message names the path
/// and the length only).
pub fn read_seed_file(path: &std::path::Path) -> Result<zeroize::Zeroizing<[u8; 32]>, String> {
    use zeroize::Zeroize;
    let mut raw = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut out = zeroize::Zeroizing::new([0u8; 32]);
    let res = if raw.len() == 32 {
        out.copy_from_slice(&raw);
        Ok(())
    } else {
        let trimmed = raw.trim_ascii();
        if trimmed.len() == 64 && hex::decode_to_slice(trimmed, out.as_mut()).is_ok() {
            Ok(())
        } else {
            Err(format!(
                "{}: {} bytes, not a 32-byte seed (raw, or 64 hex characters)",
                path.display(),
                raw.len()
            ))
        }
    };
    raw.zeroize();
    res.map(|()| out)
}

/// Drive a future that completes without waiting (the PKCS#11 signer's async
/// methods do their work synchronously); yields if one does pend.
#[cfg(feature = "pkcs11")]
fn block_on<F: core::future::Future>(f: F) -> F::Output {
    let mut f = core::pin::pin!(f);
    let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
    loop {
        if let core::task::Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
        std::thread::yield_now();
    }
}

/// The ykcs11 label of a PIV slot's private key (`9c`: "Private key for
/// Digital Signature"), as ciris-server's holder paths name it.
#[cfg(feature = "pkcs11")]
#[must_use]
pub fn piv_private_key_label(slot: &str) -> String {
    match slot {
        "9c" => "Private key for Digital Signature".to_owned(),
        "9a" => "Private key for PIV Authentication".to_owned(),
        other => format!("Private key for slot {other}"),
    }
}

/// The tool versions a holder's sitting needs (CIRISServer#1045, 2026-12-20:
/// stock Ubuntu ykman 5.2.1 and ykcs11 2.2.0 could not handle the holders'
/// Ed25519 keys; ykman 5.5.1 and ykcs11 2.7.3 did).
pub const YKMAN_MIN: (u32, u32, u32) = (5, 5, 1);
/// The ykcs11 release known to work. What is checked is what it does: the
/// module loads, finds the token, and lists `CKM_EDDSA`.
pub const YKCS11_KNOWN_GOOD: &str = "2.7.3";

/// The version `ykman --version` prints ("YubiKey Manager (ykman) version:
/// 5.5.1"), as three numbers; `None` for text that names none.
#[must_use]
pub fn parse_ykman_version(text: &str) -> Option<(u32, u32, u32)> {
    let word = text.split_whitespace().rev().find(|w| w.chars().next().is_some_and(|c| c.is_ascii_digit()))?;
    let mut it = word.trim_end_matches(|c: char| !c.is_ascii_digit()).split('.').map(|x| {
        let digits: String = x.chars().take_while(char::is_ascii_digit).collect();
        digits.parse::<u32>().ok()
    });
    let major = it.next()??;
    let minor = it.next().flatten().unwrap_or(0);
    let patch = it.next().flatten().unwrap_or(0);
    Some((major, minor, patch))
}

/// The installed ykman's version; `None` when it does not run.
#[must_use]
pub fn ykman_version() -> Option<(u32, u32, u32)> {
    let out = std::process::Command::new("ykman").arg("--version").output().ok()?;
    if !out.status.success() {
        return None;
    }
    parse_ykman_version(&String::from_utf8_lossy(&out.stdout))
}

/// What the token and its PKCS#11 module answer before any PIN.
#[cfg(feature = "pkcs11")]
#[derive(Debug, Clone)]
pub struct TokenPreflight {
    /// The module's maker and description (`C_GetInfo`).
    pub library: String,
    /// The module's version as it states it (`libraryVersion`, major.minor).
    pub library_version: String,
    /// The token present (model and serial).
    pub token: String,
    /// Whether the module lists `CKM_EDDSA` for the token.
    pub eddsa: bool,
    /// The slot's Ed25519 public key, read from its public object (no PIN).
    pub ed25519: Option<[u8; 32]>,
}

/// The public label ykcs11 gives a PIV slot's public key object.
#[cfg(feature = "pkcs11")]
fn piv_public_key_label(slot: &str) -> String {
    piv_private_key_label(slot).replacen("Private key", "Public key", 1)
}

/// **The pre-PIN check of the module and the token** (CIRISServer#1045):
/// load ykcs11, find the token, list its mechanisms, read the slot's public
/// key. No `C_Login`, so no PIN attempt can be spent. On 2026-12-20 the
/// module was opened only after the PIN, so a half-installed libykcs11 would
/// have been found after one.
///
/// # Errors
/// The module does not load or initialise, or no token is present.
#[cfg(feature = "pkcs11")]
pub fn preflight_token(module: &std::path::Path, piv_slot: &str) -> Result<TokenPreflight, String> {
    use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
    use cryptoki::mechanism::MechanismType;
    use cryptoki::object::{Attribute, AttributeType, ObjectClass};
    let ctx = Pkcs11::new(module).map_err(|e| format!("load the PKCS#11 module {}: {e}", module.display()))?;
    ctx.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
        .map_err(|e| format!("C_Initialize ({}): {e}", module.display()))?;
    let res = (|| -> Result<TokenPreflight, String> {
        let info = ctx.get_library_info().map_err(|e| format!("C_GetInfo: {e}"))?;
        let v = info.library_version();
        let slots = ctx.get_slots_with_token().map_err(|e| format!("C_GetSlotList: {e}"))?;
        let slot = *slots.first().ok_or("the module sees no token: insert the YubiKey")?;
        let t = ctx.get_token_info(slot).map_err(|e| format!("C_GetTokenInfo: {e}"))?;
        let eddsa = ctx.get_mechanism_list(slot).map_err(|e| format!("C_GetMechanismList: {e}"))?.contains(&MechanismType::EDDSA);
        let session = ctx.open_ro_session(slot).map_err(|e| format!("C_OpenSession: {e}"))?;
        let label = piv_public_key_label(piv_slot);
        let ed25519 = session
            .find_objects(&[Attribute::Class(ObjectClass::PUBLIC_KEY), Attribute::Label(label.into_bytes())])
            .ok()
            .and_then(|h| h.first().copied())
            .and_then(|h| session.get_attributes(h, &[AttributeType::EcPoint]).ok())
            .and_then(|attrs| {
                attrs.into_iter().find_map(|a| match a {
                    Attribute::EcPoint(p) => Some(p),
                    _ => None,
                })
            })
            .and_then(|der| match der.as_slice() {
                // A DER OCTET STRING of 32 bytes: the raw Ed25519 key.
                [0x04, 0x20, rest @ ..] if rest.len() == 32 => <[u8; 32]>::try_from(rest).ok(),
                _ => None,
            });
        drop(session);
        Ok(TokenPreflight {
            library: format!("{} {}", info.manufacturer_id().trim(), info.library_description().trim()),
            library_version: format!("{}.{}", v.major(), v.minor()),
            token: format!("{} {}", t.model().trim(), t.serial_number().trim()),
            eddsa,
            ed25519,
        })
    })();
    let _ = ctx.finalize();
    res
}

/// An accord holder's key as it is held: the Ed25519 half on a PKCS#11 token
/// (YubiKey PIV), the ML-DSA-65 half from a seed read off removable media.
/// The token signs the 127-byte representative `M'`; the split signer checks
/// the token's half under the stated key before it returns a signature.
#[cfg(feature = "pkcs11")]
pub struct TokenSigner {
    split: ciris_crypto::composite::SplitCompositeSigner,
    token: Box<dyn ciris_keyring::HardwareSigner>,
}

#[cfg(feature = "pkcs11")]
impl TokenSigner {
    /// Open the token (`C_Login` with `pin`: a wrong PIN spends one attempt)
    /// and pair its Ed25519 key with the ML-DSA-65 half.
    ///
    /// # Errors
    /// The token's open error, a token key that is not Ed25519, or a public
    /// key that does not decode.
    pub fn open(module: &std::path::Path, piv_slot: &str, pin: String, mldsa_seed: &[u8; 32]) -> Result<Self, String> {
        let cfg = ciris_keyring::pkcs11::Pkcs11Config {
            module_path: module.to_path_buf(),
            user_pin: Some(pin),
            key_label: Some(piv_private_key_label(piv_slot)),
            key_id: None,
            slot_index: 0,
        };
        let token = ciris_keyring::pkcs11::open_pkcs11_signer("accord-holder", &cfg)
            .map_err(|e| format!("open the YubiKey's slot-{piv_slot} key: {e}"))?;
        drop(cfg);
        if token.algorithm() != ciris_keyring::ClassicalAlgorithm::Ed25519 {
            return Err(format!("the slot-{piv_slot} key is {:?}, not Ed25519", token.algorithm()));
        }
        let public = block_on(token.public_key()).map_err(|e| format!("read the token's public key: {e}"))?;
        let ed: [u8; 32] = public
            .as_slice()
            .try_into()
            .map_err(|_| format!("the token's Ed25519 public key is {} bytes, not 32", public.len()))?;
        let split = ciris_crypto::composite::SplitCompositeSigner::new(mldsa_seed, &ed)
            .map_err(|e| format!("pair the two halves: {e}"))?;
        Ok(Self { split, token })
    }
}

#[cfg(feature = "pkcs11")]
impl CeremonySigner for TokenSigner {
    fn public_key(&self) -> &CompositePublicKey {
        self.split.public_key()
    }

    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, SignError> {
        self.split
            .sign(msg, |m_prime| {
                let sig = block_on(self.token.sign(m_prime)).map_err(|e| ciris_crypto::CryptoError::SigningFailed {
                    reason: format!("the YubiKey's C_Sign: {e}"),
                })?;
                sig.as_slice().try_into().map_err(|_| ciris_crypto::CryptoError::SigningFailed {
                    reason: format!("the YubiKey answered {} bytes, not a 64-byte Ed25519 signature", sig.len()),
                })
            })
            .map_err(|e| SignError(e.to_string()))
    }

    fn custody(&self) -> Option<Custody> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ykman_versions_read_as_three_numbers() {
        assert_eq!(parse_ykman_version("YubiKey Manager (ykman) version: 5.5.1\n"), Some((5, 5, 1)));
        assert_eq!(parse_ykman_version("YubiKey Manager (ykman) version: 5.2.1"), Some((5, 2, 1)));
        assert_eq!(parse_ykman_version("ykman 5.6"), Some((5, 6, 0)));
        assert_eq!(parse_ykman_version("no version here"), None);
        assert!(parse_ykman_version("version: 5.2.1").unwrap() < YKMAN_MIN);
        assert!(parse_ykman_version("version: 5.5.1").unwrap() >= YKMAN_MIN);
    }
}
