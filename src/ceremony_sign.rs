//! `ciris-server ceremony sign-draft` — sign one edition-2 draft as the owner
//! or as a pipeline key, on the ceremony machine (0.7.0; Eric's ceremony of
//! 2026-12-14). The accord holders sign with `genesis-ceremony sign-draft`.
//!
//! ```text
//! ciris-server ceremony sign-draft --draft d.json --out s.hex \
//!     (--owner-key-dir <dir> | --owner-home <home> | --ed25519-seed <file> --mldsa-secret <file>) [--yes]
//! ciris-server ceremony whoami (--owner-home <home> | --ed25519-seed … --mldsa-secret …)
//! ```
//!
//! - `--owner-home`: the owner key a home holds (`<home>/identity/user`, its
//!   ML-DSA-65 half in `<home>/identity/keys`), opened as `ciris-server claim`
//!   opens it (TPM-sealed, YubiKey or software, by the home's own record).
//! - `--ed25519-seed` / `--mldsa-secret`: raw 32-byte seeds, as
//!   `ciris-build-sign generate-keys` writes them (a pipeline key).
//!
//! The draft is `{protected, payload, sig_structure}` in hex (persist's
//! `Draft::to_json`, what the ceremony routes answer). Before signing it
//! prints the signer's identity reference and what the row says, and signs
//! only after `yes` on stdin (or `--yes`). Never prints key material.
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{anyhow, Context, Result};
use ciris_persist::federation::edition2::emit::Draft;

struct Args {
    draft: Option<PathBuf>,
    out: Option<PathBuf>,
    owner_home: Option<PathBuf>,
    owner_key_dir: Option<PathBuf>,
    ed_seed: Option<PathBuf>,
    ml_secret: Option<PathBuf>,
    yes: bool,
}

fn parse(mut it: impl Iterator<Item = String>) -> Result<Args> {
    let mut a = Args { draft: None, out: None, owner_home: None, owner_key_dir: None, ed_seed: None, ml_secret: None, yes: false };
    while let Some(k) = it.next() {
        let mut val = || it.next().ok_or_else(|| anyhow!("{k} needs a value"));
        match k.as_str() {
            "--draft" => a.draft = Some(PathBuf::from(val()?)),
            "--out" => a.out = Some(PathBuf::from(val()?)),
            "--owner-home" => a.owner_home = Some(PathBuf::from(val()?)),
            "--owner-key-dir" => a.owner_key_dir = Some(PathBuf::from(val()?)),
            "--ed25519-seed" => a.ed_seed = Some(PathBuf::from(val()?)),
            "--mldsa-secret" => a.ml_secret = Some(PathBuf::from(val()?)),
            "--yes" => a.yes = true,
            other => return Err(anyhow!("unknown argument {other}")),
        }
    }
    Ok(a)
}

fn read32(p: &PathBuf) -> Result<zeroize::Zeroizing<[u8; 32]>> {
    let v = zeroize::Zeroizing::new(std::fs::read(p).with_context(|| format!("read {}", p.display()))?);
    let arr: [u8; 32] = v.as_slice().try_into().map_err(|_| anyhow!("{} is not 32 bytes", p.display()))?;
    Ok(zeroize::Zeroizing::new(arr))
}

async fn signer(a: &Args) -> Result<Arc<ciris_persist::prelude::LocalSigner>> {
    if let Some(dir) = &a.owner_key_dir {
        if a.owner_home.is_some() || a.ed_seed.is_some() || a.ml_secret.is_some() {
            return Err(anyhow!("--owner-key-dir goes alone"));
        }
        // A portable keyset read in place (a USB key), as `ciris-server claim
        // --owner-key-dir` reads it.
        let alias = crate::identity::find_portable_alias(dir)?;
        eprintln!("the portable keyset {alias} in {} (read in place, nothing kept)", dir.display());
        return Ok(Arc::new(crate::identity::portable_owner_local_signer(dir, &alias).await?));
    }
    match (&a.owner_home, &a.ed_seed, &a.ml_secret) {
        (Some(home), None, None) => {
            let seed_dir = home.join("identity").join("user");
            let alias = crate::active_user_alias(&seed_dir, "");
            if alias.is_empty() {
                return Err(anyhow!("{} names no owner key (no active_user_alias)", seed_dir.display()));
            }
            let s = crate::cli_entry::open_owner_signer_for_cli(None, "9c", None, &alias, seed_dir).await?;
            Ok(Arc::new(s))
        }
        (None, Some(ed), Some(ml)) => {
            let ed = read32(ed)?;
            let ml = read32(ml)?;
            seed_signer(&ed, &ml).await
        }
        _ => Err(anyhow!("give --owner-home, or --ed25519-seed with --mldsa-secret")),
    }
}

/// A pipeline key's signer from its two raw seeds (what `--ed25519-seed` /
/// `--mldsa-secret` open). Public for the ceremony's rehearsal test.
pub async fn seed_signer(ed: &[u8; 32], ml: &[u8; 32]) -> Result<Arc<ciris_persist::prelude::LocalSigner>> {
    let classical = ciris_keyring::Ed25519SoftwareSigner::from_bytes(ed, "ceremony-pipeline".to_owned())
        .map_err(|e| anyhow!("the Ed25519 half: {e}"))?;
    let pqc = ciris_keyring::MlDsa65SoftwareSigner::from_seed_bytes(ml, "ceremony-pipeline-pqc".to_owned())
        .map_err(|e| anyhow!("the ML-DSA-65 half: {e}"))?;
    let s = ciris_persist::prelude::LocalSigner::from_hardware_parts(
        Arc::new(classical),
        "ceremony-pipeline".to_owned(),
        Some(Arc::new(pqc)),
        Some("ceremony-pipeline-pqc".to_owned()),
    )
    .await
    .map_err(|e| anyhow!("compose the signer: {e}"))?;
    Ok(Arc::new(s))
}

/// Sign a draft as `signer` (what `sign-draft` does after the prompt).
pub async fn sign(signer: Arc<ciris_persist::prelude::LocalSigner>, d: &Draft) -> Result<Vec<u8>> {
    crate::rooms::Writer::of(signer).await?.sign(d).await
}

/// A draft from a route's answer (`{"draft": …}`) or the draft itself.
pub fn draft_of(v: &serde_json::Value) -> Result<Draft> {
    let d = if v.get("draft").is_some() { &v["draft"] } else { v };
    let h = |k: &str| -> Result<Vec<u8>> {
        hex::decode(d[k].as_str().ok_or_else(|| anyhow!("the draft has no {k}"))?).map_err(|e| anyhow!("{k}: {e}"))
    };
    Ok(Draft { protected: h("protected")?, payload: h("payload")?, sig_structure: h("sig_structure")? })
}

fn read_draft(p: &PathBuf) -> Result<Draft> {
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(p).with_context(|| format!("read {}", p.display()))?)?;
    draft_of(&v)
}

/// What the row says, for the signer to read before signing.
fn summary(d: &Draft) -> String {
    match ciris_verify_core::cde::decode(&d.payload) {
        Ok(v) => {
            let text = format!("{v:?}");
            if text.len() > 4000 {
                format!("{}… ({} more characters)", &text[..4000], text.len() - 4000)
            } else {
                text
            }
        }
        Err(e) => format!("(the payload does not decode: {e:?})"),
    }
}

pub(crate) async fn run_cli(mut it: impl Iterator<Item = String>) -> Result<()> {
    match it.next().as_deref() {
        Some("whoami") => {
            let a = parse(it)?;
            let w = crate::rooms::Writer::of(signer(&a).await?).await?;
            println!("{}", w.iss());
            Ok(())
        }
        Some("sign-draft") => {
            let a = parse(it)?;
            let (Some(dp), Some(out)) = (&a.draft, &a.out) else {
                return Err(anyhow!("sign-draft needs --draft and --out"));
            };
            if out.exists() {
                return Err(anyhow!("{} exists; not overwriting", out.display()));
            }
            let d = read_draft(dp)?;
            let w = crate::rooms::Writer::of(signer(&a).await?).await?;
            eprintln!("signer: {}", w.iss());
            eprintln!("the row: {}", summary(&d));
            if !a.yes {
                eprint!("sign this row? type yes: ");
                let mut line = String::new();
                std::io::stdin().read_line(&mut line)?;
                if line.trim() != "yes" {
                    return Err(anyhow!("not signed"));
                }
            }
            let statement = w.sign(&d).await?;
            ciris_persist::ask::rows::decode_statement(&statement).map_err(|e| anyhow!("the signed row does not read back: {e}"))?;
            std::fs::write(out, hex::encode(&statement)).with_context(|| format!("write {}", out.display()))?;
            let row = ciris_persist::federation::edition2::names::RowId::of_statement(&statement).map(|r| r.hex());
            eprintln!("signed: row {} -> {}", row.unwrap_or_default(), out.display());
            Ok(())
        }
        other => Err(anyhow!("ceremony: sign-draft or whoami, not {other:?}")),
    }
}
