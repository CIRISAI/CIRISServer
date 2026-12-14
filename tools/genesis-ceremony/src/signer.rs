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
