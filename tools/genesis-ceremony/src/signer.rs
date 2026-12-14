//! Who signs. Every statement of the ceremony is one composite
//! ML-DSA-65-Ed25519 signature (COSE alg -70100) by the key it is minted
//! under; the tool never holds a key it did not need, and never writes one out.
//!
//! [`CeremonySigner`] is the one seam between the ceremony and a key's
//! custody. This run ships the software signer only ([`SoftwareSigner`],
//! dry-run test keys).
//!
//! # HARDWARE SIGNER: NOT BUILT (out of scope for this run)
//!
//! A holder of the real ceremony keeps the Ed25519 half on a YubiKey 5 FIPS
//! (PIV slot 9c) and the ML-DSA-65 half `removable_offline` on separate
//! media (CC 4.2.3). The hardware signer implements [`CeremonySigner`] over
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
