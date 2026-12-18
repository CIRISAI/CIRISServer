//! `ciris-server accord sign-bytes` — an accord holder signs a file's exact bytes.
//!
//! The agent's accord manifest has to be signed by an accord holder, and with the
//! 2025 root retired A1 is the only signer left. Every other holder-signing path in
//! this crate signs a fixed shape (an invocation, a family cosign, a final-genesis
//! plan, a canonical add). This one signs whatever bytes it is given, so its guards
//! carry the weight:
//!
//! 1. **The right token before the PIN.** The existing PIV preflight refuses a
//!    YubiKey it can positively identify as another holder, so no PIN attempt is
//!    spent on the wrong one. `--key-id` is the holder's label (`A1`), which
//!    names its YubiKey slot and its USB-wrapped ML-DSA-65 seed.
//! 2. **One composite signature, CC 2.6.1.7 (0.6).** ML-DSA-65-Ed25519: both
//!    halves sign `M' = message_representative(bytes)` (the YubiKey the Ed25519
//!    half, the USB seed the ML-DSA-65 half with the composite label as its
//!    context), assembled to 3373 bytes by `ciris_keyring::composite::composite_sign`,
//!    which checks both halves under the composite key before returning. The
//!    bound two-field hybrid of 0.5 is retired: persist 62.0.3 refuses it.
//! 3. **Self-verify before output**, under the composite public key of the two
//!    signers, and the holder's identity reference is derived from that key and
//!    printed. With `--identity-ref`, a key whose reference differs is refused
//!    and nothing is printed.
//! 4. **The roster is the receiver's.** Whether that identity is an accord holder
//!    in force is decided where the signature is used: a 0.6 node's
//!    `verify_accord_holder_signature` (persist 62.0.3, the Kernel's root lane
//!    over the genesis bundle), the agent's A1 gate. A CLI with no node has no
//!    bundle to read.
//!
//! The bytes are signed exactly as read: no canonicalisation, no newline handling.
//! stdout carries the one JSON object and nothing else (`main` skips tracing setup
//! for this verb, because the tracing sink writes to stdout); prompts and errors go
//! to stderr. Nothing is written to disk. The ML-DSA seed is unwrapped in memory by
//! `UsbWrappedMlDsa65Signer` and never leaves the process.
//!
//! **The 11-21 genesis layout.** The real genesis holders' ML-DSA-65 half is a
//! plain 32-byte hex seed on the holder's stick (`GENESIS-2026-11-21/A1-mldsa65.seed`),
//! not a YubiKey-wrapped file; the Ed25519 half is still the YubiKey's PIV key
//! (A1's matches the key its June USB file names). `--mldsa-seed <file>` takes
//! that path in place of `--usb`, and requires `--identity-ref`, because a bare
//! seed names no holder: the composite of the two halves must derive the
//! published reference or nothing is printed.

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

const USAGE: &str =
    "usage: ciris-server accord sign-bytes --key-id <holder> --usb <dir> --in <file> \
     [--identity-ref <ref>] [--pin-stdin] [--piv-slot 9c] [--module <libykcs11>]\n\
     11-21 genesis holders: --key-id <holder> --mldsa-seed <USB>/GENESIS-2026-11-21/<holder>-mldsa65.seed \
     --in <file> --identity-ref <ref> (the ML-DSA-65 half is a plain 32-byte hex seed, the Ed25519 half the YubiKey)";

/// Parsed flags.
#[derive(Debug, Default, PartialEq, Eq)]
struct Args {
    key_id: String,
    usb: String,
    /// The 11-21 genesis layout: a plain hex ML-DSA-65 seed file (no USB wrap).
    mldsa_seed: Option<String>,
    input: String,
    identity_ref: Option<String>,
    pin_stdin: bool,
    piv_slot: Option<String>,
    module: Option<String>,
}

fn parse(mut args: impl Iterator<Item = String>) -> Result<Args> {
    let mut a = Args::default();
    while let Some(arg) = args.next() {
        let mut val = |name: &str| args.next().with_context(|| format!("{name} needs a value"));
        match arg.as_str() {
            "--key-id" => a.key_id = val("--key-id")?,
            "--usb" => a.usb = val("--usb")?,
            "--mldsa-seed" => a.mldsa_seed = Some(val("--mldsa-seed")?),
            "--in" => a.input = val("--in")?,
            "--identity-ref" => a.identity_ref = Some(val("--identity-ref")?),
            "--pin-stdin" => a.pin_stdin = true,
            "--piv-slot" => a.piv_slot = Some(val("--piv-slot")?),
            "--module" => a.module = Some(val("--module")?),
            other => bail!("unknown accord-sign-bytes arg: {other}\n{USAGE}"),
        }
    }
    if a.key_id.is_empty() || a.input.is_empty() || (a.usb.is_empty() == a.mldsa_seed.is_none()) {
        bail!("--key-id, --in and exactly one of --usb / --mldsa-seed are required\n{USAGE}");
    }
    if a.mldsa_seed.is_some() && a.identity_ref.is_none() {
        // A bare seed file names no holder; the reference is what ties it to one.
        bail!("--mldsa-seed needs --identity-ref (the holder's published reference)\n{USAGE}");
    }
    Ok(a)
}

/// What a composite signature over `bytes` came out as: the signer's
/// identity reference (from the composite public key) and the 3373 bytes.
struct Signed {
    identity_ref: String,
    public_key: Vec<u8>,
    signature: Vec<u8>,
}

/// Verify the composite `sig` over `bytes` under `public_key` (1984 bytes) and
/// return the identity reference the key is.
fn verify(bytes: &[u8], public_key: &[u8], sig: &[u8]) -> Result<String> {
    let pk = ciris_crypto::composite::CompositePublicKey::from_bytes(public_key)
        .map_err(|e| anyhow!("the composite public key does not decode: {e}"))?;
    pk.verify(bytes, sig)
        .map_err(|e| anyhow!("the composite signature does not verify under the signer's own key: {e}"))?;
    Ok(ciris_verify_core::edition2::identity_ref(&ciris_verify_core::edition2::thumbprint(&pk)))
}

/// The output object. `sha256` is over the exact input bytes.
fn output(key_id: &str, bytes: &[u8], s: &Signed) -> serde_json::Value {
    let b64 = base64::engine::general_purpose::STANDARD;
    serde_json::json!({
        "key_id": key_id,
        "identity_ref": s.identity_ref,
        "alg": "ML-DSA-65-Ed25519",
        "composite_signature_base64": b64.encode(&s.signature),
        "composite_public_key_base64": b64.encode(&s.public_key),
        "sha256": hex::encode(Sha256::digest(bytes)),
    })
}

/// Read the PIN: one line from stdin with `--pin-stdin`, else a no-echo prompt on
/// the controlling terminal. Nothing is printed to stdout either way.
fn read_pin(from_stdin: bool) -> Result<String> {
    use std::io::{BufRead, Write};
    let mut line = String::new();
    if from_stdin {
        std::io::stdin()
            .lock()
            .read_line(&mut line)
            .context("read the PIN from stdin")?;
    } else {
        let tty = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .context("no terminal to prompt for the PIN on; pass --pin-stdin")?;
        let stty = |arg: &str| {
            std::process::Command::new("stty")
                .arg(arg)
                .stdin(tty.try_clone().expect("tty handle"))
                .status()
        };
        let _ = stty("-echo");
        eprint!("YubiKey PIV PIN: ");
        let _ = std::io::stderr().flush();
        let res = std::io::BufReader::new(&tty).read_line(&mut line);
        let _ = stty("echo");
        eprintln!();
        res.context("read the PIN from the terminal")?;
    }
    let pin = line.trim_end_matches(['\r', '\n']).to_string();
    line.zeroize();
    if pin.is_empty() {
        bail!("empty PIN");
    }
    Ok(pin)
}

/// The verb. Prints the JSON object on success; returns Err (stdout untouched) on
/// any failure, which `main` turns into a non-zero exit.
pub async fn run_cli(args: impl Iterator<Item = String>) -> Result<()> {
    let a = parse(args)?;
    let bytes = std::fs::read(&a.input).with_context(|| format!("read {}", a.input))?;
    let mut pin = read_pin(a.pin_stdin)?;
    let signed = sign(&a, &bytes, Some(pin.clone())).await;
    pin.zeroize();
    let mut signed = signed?;
    signed.identity_ref = verify(&bytes, &signed.public_key, &signed.signature)?;
    if let Some(want) = &a.identity_ref {
        if want != &signed.identity_ref {
            bail!(
                "the token's composite key is {}, not {want}: refusing to print a signature by another key",
                signed.identity_ref
            );
        }
    }
    println!("{}", output(&a.key_id, &bytes, &signed));
    eprintln!(
        "signed {} bytes as {} ({}; sha256 {}); the composite verified under the token's own key. \
         Whether {} is an accord holder in force is the receiving node's check.",
        bytes.len(),
        a.key_id,
        signed.identity_ref,
        hex::encode(Sha256::digest(&bytes)),
        signed.identity_ref,
    );
    Ok(())
}

#[cfg(feature = "pkcs11")]
async fn sign(a: &Args, bytes: &[u8], user_pin: Option<String>) -> Result<Signed> {
    let pkcs11 = crate::accord_provision::ProvisionPkcs11 {
        user_pin,
        piv_slot: a.piv_slot.clone(),
        module_path: a.module.clone(),
    };
    eprintln!(
        "opening {}'s YubiKey and ML-DSA key; touch the YubiKey when it blinks",
        a.key_id
    );
    let usb = (!a.usb.is_empty()).then_some(a.usb.as_str());
    let (public_key, _, signature) =
        sign_with_holder(&a.key_id, usb, a.mldsa_seed.as_deref(), &pkcs11, |_| Ok(bytes.to_vec())).await?;
    Ok(Signed { identity_ref: String::new(), public_key, signature })
}

/// Open a holder's two halves (the YubiKey's Ed25519, and the ML-DSA-65 key
/// from `usb` or from a plain seed file), hand `message_for` the composite
/// public key, and sign what it answers. Returns `(public key, the signed
/// bytes, the composite signature)`. The caller that must name the key inside
/// what it signs (an accord invocation) builds its bytes in `message_for`.
#[cfg(feature = "pkcs11")]
pub(crate) async fn sign_with_holder(
    key_id: &str,
    usb: Option<&str>,
    mldsa_seed: Option<&str>,
    pkcs11: &crate::accord_provision::ProvisionPkcs11,
    message_for: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let (ed, ml) = match (usb, mldsa_seed) {
        (Some(usb), None) => crate::accord_provision::open_holder_signers(key_id, usb, pkcs11)
            .await
            .map_err(|(_, msg)| anyhow!(msg))?,
        (None, Some(path)) => {
            let ml = open_seed_file(path, key_id)?;
            let ed = crate::accord_provision::open_holder_ed25519(key_id, pkcs11).map_err(|(_, msg)| anyhow!(msg))?;
            (ed, ml)
        }
        _ => bail!("exactly one of the USB directory and the ML-DSA seed file is needed"),
    };
    let public = ciris_keyring::composite::composite_public_key(ed.as_ref(), ml.as_ref())
        .await
        .map_err(|e| anyhow!("read the token's composite public key: {e}"))?;
    let message = message_for(public.as_bytes())?;
    let signature = ciris_keyring::composite::composite_sign(ed.as_ref(), ml.as_ref(), &public, &message)
        .await
        .map_err(|e| anyhow!("hardware sign failed (touch timed out?): {e}"))?;
    Ok((public.as_bytes().to_vec(), message, signature))
}

/// Without the hardware backend nothing opens a holder's key.
#[cfg(not(feature = "pkcs11"))]
pub(crate) async fn sign_with_holder(
    _key_id: &str,
    _usb: Option<&str>,
    _mldsa_seed: Option<&str>,
    _pkcs11: &crate::accord_provision::ProvisionPkcs11,
    _message_for: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    bail!("signing as an accord holder needs the `pkcs11` feature (on by default); rebuild with it")
}

/// The 11-21 genesis ML-DSA-65 half: a file holding the 32-byte seed as 64
/// hex characters. Read, decoded and scrubbed here; never printed.
fn open_seed_file(path: &str, key_id: &str) -> Result<std::sync::Arc<dyn ciris_keyring::PqcSigner>> {
    let mut text = std::fs::read_to_string(path).with_context(|| format!("read the ML-DSA seed file {path}"))?;
    let decoded = hex::decode(text.trim());
    text.zeroize();
    let mut seed = decoded.map_err(|_| anyhow!("{path} is not a hex ML-DSA-65 seed"))?;
    let signer = ciris_keyring::MlDsa65SoftwareSigner::from_seed_bytes(&seed, format!("{key_id}-mldsa65"));
    seed.zeroize();
    let signer = signer.map_err(|e| anyhow!("{path}: {e}"))?;
    Ok(std::sync::Arc::new(signer))
}

#[cfg(not(feature = "pkcs11"))]
async fn sign(_a: &Args, _bytes: &[u8], _pin: Option<String>) -> Result<Signed> {
    bail!("accord sign-bytes needs the `pkcs11` feature (on by default); rebuild with it")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(s: &[&str]) -> impl Iterator<Item = String> {
        s.iter()
            .map(|x| x.to_string())
            .collect::<Vec<_>>()
            .into_iter()
    }

    #[test]
    fn parse_requires_key_usb_and_input() {
        assert!(parse(argv(&["--key-id", "A1", "--usb", "/u"])).is_err());
        assert!(parse(argv(&[
            "--key-id", "A1", "--usb", "/u", "--in", "m", "--bogus"
        ]))
        .is_err());
        let a = parse(argv(&[
            "--key-id",
            "A1",
            "--usb",
            "/u",
            "--in",
            "m",
            "--pin-stdin",
            "--piv-slot",
            "9a",
        ]))
        .unwrap();
        assert_eq!(a.key_id, "A1");
        assert!(a.pin_stdin);
        assert_eq!(a.piv_slot.as_deref(), Some("9a"));
    }

    #[test]
    fn a_genesis_seed_file_takes_the_place_of_the_usb_and_needs_the_reference() {
        let seed = ["--key-id", "A1", "--mldsa-seed", "/u/GENESIS-2026-11-21/A1-mldsa65.seed", "--in", "m"];
        // No reference: a bare seed file names no holder.
        assert!(parse(argv(&seed)).is_err());
        let mut with_ref = seed.to_vec();
        with_ref.extend(["--identity-ref", "urn:x"]);
        let a = parse(argv(&with_ref)).unwrap();
        assert_eq!(a.mldsa_seed.as_deref(), Some("/u/GENESIS-2026-11-21/A1-mldsa65.seed"));
        assert!(a.usb.is_empty());
        // Both custody shapes at once: refused.
        let mut both = with_ref.clone();
        both.extend(["--usb", "/u"]);
        assert!(parse(argv(&both)).is_err());
    }

    /// 0.6 (persist 62.0.3): the output is ONE composite signature; it
    /// verifies under the signer's composite key and names the identity
    /// reference that key is. A flipped byte does not verify.
    #[test]
    fn a_composite_verifies_and_names_its_identity_ref() {
        let sk = ciris_crypto::composite::CompositeSigningKey::from_seeds(&[7u8; 32], &[9u8; 32]);
        let pk = sk.public_key().as_bytes().to_vec();
        let sig = sk.sign(b"manifest bytes").unwrap();
        assert_eq!(sig.len(), 3373);
        let r = verify(b"manifest bytes", &pk, &sig).unwrap();
        assert_eq!(
            r,
            ciris_verify_core::edition2::identity_ref(&ciris_verify_core::edition2::thumbprint(sk.public_key()))
        );
        let mut bad = sig.clone();
        bad[100] ^= 1;
        assert!(verify(b"manifest bytes", &pk, &bad).is_err());
        assert!(verify(b"other bytes", &pk, &sig).is_err());
    }
}
