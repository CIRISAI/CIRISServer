//! **Sealing a wake to a phone** (Web Push message encryption, RFC 8291 over
//! RFC 8188 `aes128gcm`), the same for Apple, Google and the open standard: they
//! carry bytes only the phone opens. And the gateway's own signature towards a
//! push service of the open standard (VAPID, RFC 8292).

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes128Gcm, Nonce};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hkdf::Hkdf;
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding};
use p256::{PublicKey, SecretKey};
use sha2::Sha256;

/// An uncompressed point of P-256.
const POINT: usize = 65;
/// The record size named in the header; a wake is one short record.
const RECORD: u32 = 4096;

fn random<const N: usize>() -> Result<[u8; N], String> {
    let mut b = [0u8; N];
    ciris_crypto::random::fill(&mut b).map_err(|e| format!("rng: {e}"))?;
    Ok(b)
}

fn new_key() -> Result<SecretKey, String> {
    // A random scalar is out of range about once in 2^32.
    for _ in 0..8 {
        if let Ok(k) = SecretKey::from_slice(&random::<32>()?) {
            return Ok(k);
        }
    }
    Err("no key was made".to_owned())
}

fn point(k: &PublicKey) -> Vec<u8> {
    k.to_encoded_point(false).as_bytes().to_vec()
}

/// What a phone gives so that others can seal to it: its public key and its
/// secret, as Web Push names them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receiver {
    key: PublicKey,
    auth: [u8; 16],
}

impl Receiver {
    /// From `p256dh` and `auth` (base64url).
    #[must_use]
    pub fn read(p256dh: &str, auth: &str) -> Option<Self> {
        let b = |s: &str| URL_SAFE_NO_PAD.decode(s.trim_end_matches('=')).ok();
        let key = b(p256dh).filter(|k| k.len() == POINT)?;
        Some(Self { key: PublicKey::from_sec1_bytes(&key).ok()?, auth: b(auth)?.try_into().ok()? })
    }

    /// `text` sealed to it: the whole body of a Web Push request.
    ///
    /// # Errors
    /// No randomness, or a text that does not fit one record.
    pub fn seal(&self, text: &[u8]) -> Result<Vec<u8>, String> {
        self.seal_with(text, &new_key()?, random::<16>()?)
    }

    fn seal_with(&self, text: &[u8], own: &SecretKey, salt: [u8; 16]) -> Result<Vec<u8>, String> {
        // One record holds its text, one byte of padding and the tag of 16.
        if text.len() > RECORD as usize - 17 - 16 - 4 - 1 - POINT {
            return Err("too long for one record".to_owned());
        }
        let own_point = point(&own.public_key());
        let shared = p256::ecdh::diffie_hellman(own.to_nonzero_scalar(), self.key.as_affine());
        let expand = |h: &Hkdf<Sha256>, info: &[&[u8]], out: &mut [u8]| h.expand_multi_info(info, out).map_err(|e| format!("hkdf: {e}"));
        let mut ikm = [0u8; 32];
        expand(&Hkdf::new(Some(&self.auth), shared.raw_secret_bytes()), &[b"WebPush: info\0", &point(&self.key), &own_point], &mut ikm)?;
        let h = Hkdf::<Sha256>::new(Some(&salt), &ikm);
        let (mut key, mut nonce) = ([0u8; 16], [0u8; 12]);
        expand(&h, &[b"Content-Encoding: aes128gcm\0"], &mut key)?;
        expand(&h, &[b"Content-Encoding: nonce\0"], &mut nonce)?;
        let mut padded = text.to_vec();
        // The last record's mark.
        padded.push(2);
        let sealed = Aes128Gcm::new(&key.into()).encrypt(Nonce::from_slice(&nonce), padded.as_slice()).map_err(|e| format!("aes: {e}"))?;
        let mut out = Vec::with_capacity(16 + 4 + 1 + POINT + sealed.len());
        out.extend_from_slice(&salt);
        out.extend_from_slice(&RECORD.to_be_bytes());
        out.push(POINT as u8);
        out.extend_from_slice(&own_point);
        out.extend_from_slice(&sealed);
        Ok(out)
    }
}

/// The gateway's own key towards push services of the open standard. It makes it
/// itself; nobody issues it.
pub struct Vapid {
    key: jsonwebtoken::EncodingKey,
    /// As an app hands it to its push service when it subscribes (base64url).
    pub public: String,
}

impl Vapid {
    /// A new key as the text of its file.
    ///
    /// # Errors
    /// No randomness.
    pub fn new_file() -> Result<String, String> {
        Ok(new_key()?.to_pkcs8_pem(LineEnding::LF).map_err(|e| format!("vapid: {e}"))?.to_string())
    }

    /// From its file.
    ///
    /// # Errors
    /// The file is no such key.
    pub fn read(pem: &str) -> Result<Self, String> {
        let k = SecretKey::from_pkcs8_pem(pem).map_err(|e| format!("vapid: {e}"))?;
        let key = jsonwebtoken::EncodingKey::from_ec_pem(pem.as_bytes()).map_err(|e| format!("vapid: {e}"))?;
        Ok(Self { key, public: URL_SAFE_NO_PAD.encode(point(&k.public_key())) })
    }

    /// The `Authorization` header for a push service at `origin`, good for 12
    /// hours (a service may refuse more than 24).
    ///
    /// # Errors
    /// The key does not sign.
    pub fn header(&self, origin: &str, now_s: u64) -> Result<String, String> {
        let claims = serde_json::json!({ "aud": origin, "exp": now_s + 12 * 3_600 });
        let t = jsonwebtoken::encode(&jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256), &claims, &self.key)
            .map_err(|e| format!("vapid: {e}"))?;
        Ok(format!("vapid t={t}, k={}", self.public))
    }
}

/// Open what was sealed to `key` and `auth`: what the app does. For the tests of
/// everything that seals.
///
/// # Errors
/// It was not sealed to them.
#[doc(hidden)]
pub fn open_for_tests(key: &SecretKey, auth: &[u8; 16], body: &[u8]) -> Result<Vec<u8>, String> {
    let (salt, rest) = body.split_at_checked(16).ok_or("short")?;
    let (own_point, sealed) = rest.get(5..).and_then(|r| r.split_at_checked(POINT)).ok_or("short")?;
    let sender = PublicKey::from_sec1_bytes(own_point).map_err(|e| e.to_string())?;
    let shared = p256::ecdh::diffie_hellman(key.to_nonzero_scalar(), sender.as_affine());
    let mut ikm = [0u8; 32];
    Hkdf::<Sha256>::new(Some(auth), shared.raw_secret_bytes())
        .expand_multi_info(&[b"WebPush: info\0", &point(&key.public_key()), own_point], &mut ikm)
        .map_err(|e| e.to_string())?;
    let h = Hkdf::<Sha256>::new(Some(salt), &ikm);
    let (mut k, mut nonce) = ([0u8; 16], [0u8; 12]);
    h.expand(b"Content-Encoding: aes128gcm\0", &mut k).map_err(|e| e.to_string())?;
    h.expand(b"Content-Encoding: nonce\0", &mut nonce).map_err(|e| e.to_string())?;
    let mut text = Aes128Gcm::new(&k.into()).decrypt(Nonce::from_slice(&nonce), sealed).map_err(|e| e.to_string())?;
    (text.pop() == Some(2)).then_some(text).ok_or_else(|| "padding".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b(s: &str) -> Vec<u8> {
        URL_SAFE_NO_PAD.decode(s).unwrap()
    }

    /// The example of RFC 8291, section 5.
    #[test]
    fn it_seals_as_the_standards_own_example() {
        let to = Receiver::read(
            "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4",
            "BTBZMqHH6r4Tts7J_aSIgg",
        )
        .unwrap();
        let own = SecretKey::from_slice(&b("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw")).unwrap();
        let salt = b("DGv6ra1nlYgDCS1FRnbzlw").try_into().unwrap();
        let body = to.seal_with(b"When I grow up, I want to be a watermelon", &own, salt).unwrap();
        assert_eq!(
            URL_SAFE_NO_PAD.encode(body),
            "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN"
        );
    }

    #[test]
    fn only_the_phone_opens_it_and_no_two_are_alike() {
        let (phone, auth) = (new_key().unwrap(), random::<16>().unwrap());
        let to = Receiver::read(&URL_SAFE_NO_PAD.encode(point(&phone.public_key())), &URL_SAFE_NO_PAD.encode(auth)).unwrap();
        let (x, y) = (to.seal(b"wake").unwrap(), to.seal(b"wake").unwrap());
        assert_ne!(x, y);
        assert_eq!(open_for_tests(&phone, &auth, &x).unwrap(), b"wake");
        assert!(open_for_tests(&new_key().unwrap(), &auth, &x).is_err());
        assert!(open_for_tests(&phone, &[0; 16], &x).is_err());
        assert!(to.seal(&[0; 5_000]).is_err());
    }

    #[test]
    fn a_receiver_that_is_none_is_refused() {
        for (k, a) in [("", ""), ("AAAA", "BTBZMqHH6r4Tts7J_aSIgg"), ("BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4", "AAAA")] {
            assert!(Receiver::read(k, a).is_none(), "{k} {a}");
        }
    }

    #[test]
    fn the_gateways_key_is_kept_as_a_file_and_signs() {
        let file = Vapid::new_file().unwrap();
        let v = Vapid::read(&file).unwrap();
        assert_eq!(b(&v.public).len(), POINT);
        assert_eq!(Vapid::read(&file).unwrap().public, v.public);
        let h = v.header("https://push.example.net", 1_800_000_000).unwrap();
        assert!(h.starts_with("vapid t=") && h.ends_with(&format!(", k={}", v.public)));
        assert!(Vapid::read("no key").is_err());
    }
}
