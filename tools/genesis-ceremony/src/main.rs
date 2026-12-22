//! `genesis-ceremony`: the ceremony's command line.
//!
//! ```text
//! genesis-ceremony dry-run --out DIR [--rehearsal-keys] [--family ID] [--holders A1,B1,C1]
//!                          [--seat NAME=HOST:PORT[,HOST:PORT...]]... [--t0-ms MS]
//!                          [--prior-key-material key_material.json]...
//! ```
//!
//! `dry-run` mints steps 1 to 4 under fresh SOFTWARE test keys and a MOCK
//! attestation root, reads the result back through CIRISVerify, and
//! writes it in the 21-Nov package layout.
//!
//! `sign-draft` signs one edition-2 row draft as an accord holder (YubiKey
//! slot 9c + ML-DSA-65 seed; or two software seeds in a rehearsal) after the
//! holder reads it and types yes; `voice-draft` makes the next holder's
//! further-voice draft of a signed row. See `draft.rs`.

use std::path::PathBuf;
use std::process::ExitCode;

fn usage() -> ExitCode {
    eprintln!(
        "usage: genesis-ceremony dry-run --out DIR [--family ID] [--holders A1,B1,C1] \
         [--seat NAME=HOST:PORT[,HOST:PORT...]]... [--t0-ms MS] [--prior-key-material FILE]... [--amend-add-scope S]...\n       \
         genesis-ceremony amend --predecessor PACKAGE_DIR --out DIR [--add-scope S]... [--add-seat SEAT_DRAFTS.json]... [--root DER] [--t1-ms MS] [--known-successor DIR]...\n\
         {SIGN_AMEND_USAGE}\n       \
         genesis-ceremony check-amend --predecessor PACKAGE_DIR --amend DIR [--root DER] [--import-out FILE]\n\
         {SIGN_USAGE}\n       \
         genesis-ceremony voice-draft --statement FILE --voicer IDENTITY_REF --out DRAFT.json"
    );
    ExitCode::from(2)
}

fn prior_commitments(path: &str) -> Result<Vec<[u8; 32]>, String> {
    let j: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?)
            .map_err(|e| format!("{path}: {e}"))?;
    let mut out = Vec::new();
    for h in j["holders"].as_array().ok_or(format!("{path}: no holders"))? {
        let c = h["recovery_commitment"].as_str().ok_or(format!("{path}: no recovery_commitment"))?;
        let d: [u8; 32] = hex::decode(c)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or(format!("{path}: a commitment is not 32 bytes of hex"))?;
        out.push(d);
    }
    Ok(out)
}

#[cfg(feature = "dry-run")]
fn dry_run(args: &[String]) -> Result<(), String> {
    use ciris_genesis_ceremony::dry_run::{run, DryRun};
    let mut p = DryRun::default();
    let mut out: Option<PathBuf> = None;
    let mut seats = Vec::new();
    let mut rehearsal_keys = false;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = || it.next().cloned().ok_or(format!("{a} needs a value"));
        match a.as_str() {
            "--rehearsal-keys" => rehearsal_keys = true,
            "--out" => out = Some(PathBuf::from(val()?)),
            "--family" => p.family_key_id = val()?,
            "--holders" => p.holders = val()?.split(',').map(str::to_owned).collect(),
            "--t0-ms" => p.t0_ms = Some(val()?.parse().map_err(|e| format!("--t0-ms: {e}"))?),
            "--prior-key-material" => {
                for c in prior_commitments(&val()?)? {
                    p.prior_commitments.insert(c);
                }
            },
            "--amend-add-scope" => p.amend.get_or_insert_with(Default::default).add_scope.push(val()?),
            "--seat" => {
                let v = val()?;
                let (name, hints) = v.split_once('=').ok_or("--seat NAME=HOST:PORT[,...]")?;
                let mut hs = Vec::new();
                for h in hints.split(',') {
                    let (host, port) = h.rsplit_once(':').ok_or("a dial hint is HOST:PORT")?;
                    hs.push((host.to_owned(), port.parse::<u16>().map_err(|e| format!("port: {e}"))?));
                }
                seats.push((name.to_owned(), hs));
            },
            other => return Err(format!("unknown argument {other}")),
        }
    }
    if !seats.is_empty() {
        p.seats = seats;
    }
    let out = out.ok_or("--out DIR is required")?;
    if out.join("package").exists() {
        return Err(format!("{} already holds a package; choose an empty directory", out.display()));
    }
    let r = run(&p, Some(&out))?;
    if rehearsal_keys {
        use ciris_genesis_ceremony::dry_run::{write_fresh_rehearsal_keys, write_rehearsal_key};
        let dir = out.join("rehearsal-keys");
        for (name, (ml, ed)) in p.holders.iter().zip(&r.holder_seeds) {
            write_rehearsal_key(&dir, name, ml, ed)?;
        }
        write_fresh_rehearsal_keys(&dir, &["owner", "pipeline"])?;
        println!("rehearsal keys (THROWAWAY, never for a real root): {}", dir.display());
    }
    let oid = hex::encode(r.ceremony.bundle_object_id().expect("minted"));
    println!("dry run: {} statements; bundle object id {oid}", r.ceremony.statements().len());
    println!("CIRISVerify v23.8.0 reads the bundle Valid ({} holders counted, {} seats canonical); every halt verifies under its roster",
        r.checked.placement.counted.len(), r.checked.placement.seats.len());
    println!("package: {}", out.join("package").display());
    if let Some((a, placed)) = &r.amend {
        println!(
            "amend: version {} over {}; object id {}; {} of {} holders signed; Verify reads it Valid",
            placed.version,
            oid,
            hex::encode(a.object_id),
            a.voices.len(),
            r.checked.placement.holders.len()
        );
    }
    Ok(())
}

/// `amend`: read a predecessor package (read only) through Verify, and write the
/// successor's unsigned payload for its holders to sign. Signing a real amend
/// needs the hardware signer, which this build does not have.
/// `amend`: write the UNSIGNED successor of a predecessor package, adding
/// scopes and/or seats.
fn amend(args: &[String]) -> Result<(), String> {
    use ciris_genesis_ceremony::amend::count_needed;
    use ciris_genesis_ceremony::successor;
    let (mut pred_dir, mut out, mut root, mut t1) = (None, None, None, None);
    let mut add_scope: Vec<String> = Vec::new();
    let mut seats = Vec::new();
    let mut known: Vec<(String, String)> = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = || it.next().cloned().ok_or(format!("{a} needs a value"));
        match a.as_str() {
            "--predecessor" => pred_dir = Some(PathBuf::from(val()?)),
            "--out" => out = Some(PathBuf::from(val()?)),
            "--root" => root = Some(PathBuf::from(val()?)),
            "--add-scope" => add_scope.push(val()?),
            "--add-seat" => seats.push(successor::read_seat_answer(&PathBuf::from(val()?))?),
            "--known-successor" => {
                let f = PathBuf::from(val()?);
                let f = if f.is_dir() { f.join("terms.json") } else { f };
                let j: serde_json::Value = serde_json::from_slice(&std::fs::read(&f).map_err(|e| format!("{}: {e}", f.display()))?)
                    .map_err(|e| format!("{}: {e}", f.display()))?;
                let prev = j["prev"].as_str().ok_or(format!("{}: no prev", f.display()))?.to_owned();
                let oid = j["bundle_object_id"].as_str().unwrap_or("?").to_owned();
                known.push((prev, oid));
            },
            "--t1-ms" => t1 = Some(val()?.parse::<u64>().map_err(|e| format!("--t1-ms: {e}"))?),
            other => return Err(format!("unknown argument {other}")),
        }
    }
    let pred_dir = pred_dir.ok_or("--predecessor DIR is required")?;
    let out = out.ok_or("--out DIR is required")?;
    let pred = successor::read_predecessor(&pred_dir, &roots_of(root.as_deref())?)?.placement;
    // Rule 4: one successor per predecessor.
    if let Some((_, other)) = known.iter().find(|(prev, _)| *prev == hex::encode(pred.object_id)) {
        return Err(format!("a successor of this predecessor already exists ({other}); a second would fork the lineage"));
    }
    let t1 = t1.unwrap_or_else(|| {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("time").as_millis() as u64
    });
    let oid = successor::write(&out, &pred, &add_scope, &seats, t1)?;
    println!(
        "predecessor {} reads Valid; successor version {} object id {} needs {} of {} holders under the keys it seats",
        hex::encode(pred.object_id), pred.version + 1, hex::encode(oid), count_needed(&pred), pred.holders.len()
    );
    print!("{}", successor::summary(&successor::open(&out, &pred)?, &pred));
    println!("UNSIGNED. Each holder signs with: genesis-ceremony sign-amend --predecessor {} --amend {}", pred_dir.display(), out.display());
    Ok(())
}

/// The attestation roots: one DER file, or the production baked roots.
fn roots_of(root: Option<&std::path::Path>) -> Result<ciris_verify_core::trust_anchor_store::TrustAnchorStore, String> {
    match root {
        Some(r) => Ok(ciris_genesis_ceremony::check::store_of(&std::fs::read(r).map_err(|e| format!("{}: {e}", r.display()))?)),
        None => Ok(ciris_verify_core::trust_anchor_store::baked::default_store()),
    }
}

const SIGN_AMEND_USAGE: &str = "usage: genesis-ceremony sign-amend --predecessor PACKAGE_DIR --amend DIR [--root DER] [--yes]\n  \
     accord holder (YubiKey): --key-id A1|B1|C1 --mldsa-seed FILE [--module LIBYKCS11] [--piv-slot 9c] [--pin-stdin] [--go-on-unread-slot]\n  \
     rehearsal (software seeds): --ed25519-seed FILE --mldsa-secret FILE";

/// `sign-amend`: show what the successor changes, take "yes", sign it as one
/// holder of the trust root in force, read it back through Verify, write it.
fn sign_amend(args: &[String]) -> Result<(), String> {
    use ciris_genesis_ceremony::draft::Header;
    use ciris_genesis_ceremony::signer::{read_seed_file, CeremonySigner, SoftwareSigner};
    use ciris_genesis_ceremony::successor;
    let (mut pred_dir, mut dir, mut root, mut ed_seed, mut ml_seed, mut key_id) = (None, None, None, None, None, None);
    let (mut module, mut slot, mut pin_stdin, mut yes) = (None, "9c".to_owned(), false, false);
    let mut go_on_unread = false;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = || it.next().cloned().ok_or(format!("{a} needs a value\n{SIGN_AMEND_USAGE}"));
        match a.as_str() {
            "--predecessor" => pred_dir = Some(PathBuf::from(val()?)),
            "--amend" => dir = Some(PathBuf::from(val()?)),
            "--root" => root = Some(PathBuf::from(val()?)),
            "--ed25519-seed" => ed_seed = Some(PathBuf::from(val()?)),
            "--mldsa-seed" | "--mldsa-secret" => ml_seed = Some(PathBuf::from(val()?)),
            "--key-id" => key_id = Some(val()?),
            "--module" => module = Some(PathBuf::from(val()?)),
            "--piv-slot" => slot = val()?,
            "--pin-stdin" => pin_stdin = true,
            "--go-on-unread-slot" => go_on_unread = true,
            "--yes" => yes = true,
            other => return Err(format!("unknown argument {other}\n{SIGN_AMEND_USAGE}")),
        }
    }
    let pred_dir = pred_dir.ok_or(format!("--predecessor is required\n{SIGN_AMEND_USAGE}"))?;
    let dir = dir.ok_or(format!("--amend is required\n{SIGN_AMEND_USAGE}"))?;
    let ml_seed = ml_seed.ok_or(format!("the ML-DSA-65 half (--mldsa-seed FILE) is required\n{SIGN_AMEND_USAGE}"))?;
    let roots = roots_of(root.as_deref())?;
    let pred = successor::read_predecessor(&pred_dir, &roots)?;
    let s = successor::open(&dir, &pred.placement)?;
    eprintln!("THE TRUST ROOT CHANGE ({}):\n{}", dir.display(), successor::summary(&s, &pred.placement));

    let mldsa = read_seed_file(&ml_seed)?;
    let confirm = |who: &str| -> Result<(), String> {
        eprintln!("Signing as {who}.");
        if yes {
            return Ok(());
        }
        eprint!("Type yes to sign this trust root change: ");
        if stdin_line()? != "yes" {
            return Err("not confirmed: nothing signed".into());
        }
        Ok(())
    };
    let signer: Box<dyn CeremonySigner> = if let Some(ed) = &ed_seed {
        let ed = read_seed_file(ed)?;
        let x = SoftwareSigner::from_seeds(&mldsa, &ed, None);
        confirm(&format!("{} (software seeds, rehearsal)", x.identity_ref()))?;
        Box::new(x)
    } else {
        let label = key_id.as_deref().ok_or(format!("--key-id names the holder\n{SIGN_AMEND_USAGE}"))?;
        let (_, want) = GENESIS_HOLDER_ED25519.iter().find(|(l, _)| *l == label).ok_or(format!("{label} is no genesis holder"))?;
        let h = pred
            .placement
            .holders
            .iter()
            .find(|h| b64_encode(h.key.ed25519_half()) == *want)
            .ok_or(format!("the trust root in force does not seat {label}'s key"))?;
        // The token check reads only the key and the reference.
        let header = Header {
            kid: h.kid,
            iss: h.identity_ref.clone(),
            sub: pred.placement.family_key_id.clone(),
            typ: ciris_verify_core::edition2::genesis::GENESIS_BUNDLE_TYP.into(),
            row_type: String::new(),
            family: String::new(),
        };
        token_signer(&mldsa, Some(label), &header, module, &slot, pin_stdin, go_on_unread, &confirm)?
    };
    drop(mldsa);
    let out = dir.join(format!("voice-{}.cose", &hex::encode(signer.kid())[..16]));
    if out.exists() {
        return Err(format!("{} exists: this holder has signed already", out.display()));
    }
    let st = successor::voice(&s, &pred, signer.as_ref(), &roots)?;
    std::fs::write(&out, &st).map_err(|e| format!("{}: {e}", out.display()))?;
    eprintln!("signed as {}: {}", signer.identity_ref(), out.display());
    match successor::check(&dir, &pred, &roots) {
        Ok(_) => eprintln!("the count is met: run check-amend"),
        Err(e) => eprintln!("not complete yet: {e}"),
    }
    Ok(())
}

/// `check-amend`: read the signed successor through Verify and write the body
/// a node's `POST /v1/trust-root/import` takes.
fn check_amend(args: &[String]) -> Result<(), String> {
    use ciris_genesis_ceremony::successor;
    let (mut pred_dir, mut dir, mut root, mut out) = (None, None, None, None);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = || it.next().cloned().ok_or(format!("{a} needs a value"));
        match a.as_str() {
            "--predecessor" => pred_dir = Some(PathBuf::from(val()?)),
            "--amend" => dir = Some(PathBuf::from(val()?)),
            "--root" => root = Some(PathBuf::from(val()?)),
            "--import-out" => out = Some(PathBuf::from(val()?)),
            other => return Err(format!("unknown argument {other}")),
        }
    }
    let (Some(pred_dir), Some(dir)) = (pred_dir, dir) else {
        return Err("usage: genesis-ceremony check-amend --predecessor PACKAGE_DIR --amend DIR [--root DER] [--import-out FILE]".into());
    };
    let roots = roots_of(root.as_deref())?;
    let pred = successor::read_predecessor(&pred_dir, &roots)?;
    let (p, statements) = successor::check(&dir, &pred, &roots)?;
    println!("VALID: version {}, {}, signed by {}", p.version, hex::encode(p.object_id), p.counted.join(", "));
    for s in &p.seats {
        println!("  seat {}", s.identity_ref);
    }
    if let Some(out) = out {
        if out.exists() {
            return Err(format!("{} exists; not overwritten", out.display()));
        }
        let body = serde_json::json!({ "statements": statements.iter().map(hex::encode).collect::<Vec<_>>() });
        std::fs::write(&out, body.to_string() + "\n").map_err(|e| format!("{}: {e}", out.display()))?;
        println!("import body: {}", out.display());
    }
    Ok(())
}

/// The OS's usual ykcs11 module (Yubico PIV), as ciris-server resolves it:
/// the first that exists, else the first named.
fn default_ykcs11_module() -> PathBuf {
    let candidates: &[&str] = if cfg!(target_os = "macos") {
        &["/opt/homebrew/lib/libykcs11.dylib", "/usr/local/lib/libykcs11.dylib"]
    } else if cfg!(target_os = "windows") {
        &[r"C:\Program Files\Yubico\Yubico PIV Tool\bin\libykcs11.dll", "libykcs11.dll"]
    } else {
        &["/usr/lib/x86_64-linux-gnu/libykcs11.so", "/usr/lib/libykcs11.so", "/usr/local/lib/libykcs11.so"]
    };
    candidates.iter().map(PathBuf::from).find(|p| p.exists()).unwrap_or_else(|| PathBuf::from(candidates[0]))
}

/// The 11-21 genesis accord holders' Ed25519 halves (base64, public), as
/// ciris-server's `GENESIS_HOLDER_ED25519` lists them: a token that holds
/// another holder's key is named before any PIN is typed.
const GENESIS_HOLDER_ED25519: [(&str, &str); 3] = [
    ("A1", "HMxA7KlgwUn5oWQlufB4aeFouTmFGsTILNphe0E3KlM="),
    ("B1", "PyQ8he9WTXrhRTjPzP7kpRBKr+hBK3Pe0+qvaSkfPg4="),
    ("C1", "Lj9+kYThGYBTj/iJ6CKE1mweMIDuoeW3VrrpmRQ1kfQ="),
];

/// The slot's Ed25519 public key read with no PIN through `ykman` (the last
/// 32 bytes of the exported SubjectPublicKeyInfo); `None` on any failure.
fn piv_slot_ed25519(slot: &str) -> Option<[u8; 32]> {
    let out = std::process::Command::new("ykman").args(["piv", "keys", "export", slot, "-"]).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let pem = String::from_utf8_lossy(&out.stdout);
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    let der = b64_decode(body.trim())?;
    der.get(der.len().checked_sub(32)?..)?.try_into().ok()
}

/// Minimal standard base64 (with padding) decoder, for one PEM body.
fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32)
    };
    let bytes: Vec<u8> = s.bytes().filter(|c| !c.is_ascii_whitespace()).collect();
    if bytes.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::new();
    for chunk in bytes.chunks(4) {
        let pad = chunk.iter().rev().take_while(|c| **c == b'=').count();
        let mut n = 0u32;
        for (i, c) in chunk.iter().enumerate() {
            n |= if *c == b'=' { 0 } else { val(*c)? } << (18 - 6 * i);
        }
        let b = n.to_be_bytes();
        out.extend_from_slice(&b[1..4 - pad]);
    }
    Some(out)
}

fn b64_encode(b: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in b.chunks(3) {
        let n = (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                s.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                s.push('=');
            }
        }
    }
    s
}

/// One line from stdin, without its line end.
fn stdin_line() -> Result<String, String> {
    let mut line = String::new();
    std::io::stdin().read_line(&mut line).map_err(|e| format!("read stdin: {e}"))?;
    Ok(line.trim_end_matches(['\r', '\n']).to_owned())
}

/// The PIV PIN: a line of stdin with `--pin-stdin`, else a no-echo prompt on
/// the terminal. Never printed.
#[cfg(feature = "pkcs11")]
fn read_pin(from_stdin: bool) -> Result<String, String> {
    use std::io::{BufRead, Write};
    use zeroize::Zeroize;
    let mut line = String::new();
    if from_stdin {
        std::io::stdin().lock().read_line(&mut line).map_err(|e| format!("read the PIN from stdin: {e}"))?;
    } else {
        let tty = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .map_err(|e| format!("no terminal to ask the PIN on ({e}); pass --pin-stdin"))?;
        let stty = |arg: &str| {
            tty.try_clone().ok().map(|t| std::process::Command::new("stty").arg(arg).stdin(t).status())
        };
        let _ = stty("-echo");
        eprint!("YubiKey PIV PIN: ");
        let _ = std::io::stderr().flush();
        let res = std::io::BufReader::new(&tty).read_line(&mut line);
        let _ = stty("echo");
        eprintln!();
        res.map_err(|e| format!("read the PIN from the terminal: {e}"))?;
    }
    let pin = line.trim_end_matches(['\r', '\n']).to_owned();
    line.zeroize();
    if pin.is_empty() {
        return Err("empty PIN".into());
    }
    Ok(pin)
}

const SIGN_USAGE: &str = "usage: genesis-ceremony sign-draft --draft DRAFT.json --out FILE.statement [--yes]\n  \
     DRAFT.json: a row's draft, or a holder's voice over a later trust root (a node's canonical/voice-draft answer)\n  \
     accord holder (YubiKey): --mldsa-seed FILE [--key-id A1] [--identity-ref REF] [--module LIBYKCS11] [--piv-slot 9c] [--pin-stdin] [--go-on-unread-slot]\n  \
     needs ykman 5.5.1 or later and ykcs11 2.7.3 or later (checked before the PIN)\n  \
     rehearsal (software seeds): --ed25519-seed FILE --mldsa-secret FILE";

/// `sign-draft`: show the draft, take "yes", sign as the holder, check the
/// statement through Verify, write it.
fn sign_draft(args: &[String]) -> Result<(), String> {
    use ciris_genesis_ceremony::draft;
    use ciris_genesis_ceremony::signer::{read_seed_file, CeremonySigner, SoftwareSigner};
    let (mut draft_path, mut out, mut ed_seed, mut ml_seed, mut key_id, mut want_ref) = (None, None, None, None, None, None);
    let (mut module, mut slot, mut pin_stdin, mut yes) = (None, "9c".to_owned(), false, false);
    let mut go_on_unread = false;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = || it.next().cloned().ok_or(format!("{a} needs a value\n{SIGN_USAGE}"));
        match a.as_str() {
            "--draft" => draft_path = Some(PathBuf::from(val()?)),
            "--out" => out = Some(PathBuf::from(val()?)),
            "--ed25519-seed" => ed_seed = Some(PathBuf::from(val()?)),
            "--mldsa-seed" | "--mldsa-secret" => ml_seed = Some(PathBuf::from(val()?)),
            "--key-id" => key_id = Some(val()?),
            "--identity-ref" => want_ref = Some(val()?),
            "--module" => module = Some(PathBuf::from(val()?)),
            "--piv-slot" => slot = val()?,
            "--pin-stdin" => pin_stdin = true,
            "--go-on-unread-slot" => go_on_unread = true,
            "--yes" => yes = true,
            other => return Err(format!("unknown argument {other}\n{SIGN_USAGE}")),
        }
    }
    let draft_path = draft_path.ok_or(format!("--draft is required\n{SIGN_USAGE}"))?;
    let out = out.ok_or(format!("--out is required\n{SIGN_USAGE}"))?;
    let ml_seed = ml_seed.ok_or(format!("the ML-DSA-65 half (--mldsa-seed FILE) is required\n{SIGN_USAGE}"))?;
    if out.exists() {
        return Err(format!("{} exists; a statement is never overwritten", out.display()));
    }
    let text = std::fs::read_to_string(&draft_path).map_err(|e| format!("{}: {e}", draft_path.display()))?;
    let d = draft::draft_of_json(&text)?;
    // 0.7.7 (CIRISServer#1052): a holder's voice over a LATER trust root, as
    // a node's `POST /v1/accord/canonical/voice-draft` answers it, is a new
    // form. Every other draft takes the path it took before, unchanged.
    let bundle = draft::is_bundle_voice_draft(&d);
    let header = if bundle {
        let v = draft::check_bundle_voice_draft(&d)?;
        let pred = draft::predecessor_of_json(&text);
        eprintln!("THE LATER TRUST ROOT ({}):\n{}", draft_path.display(), draft::bundle_voice_summary(&v, pred.as_ref())?);
        v.header()
    } else {
        let header = draft::check_draft(&d)?;
        eprintln!("THE DRAFT ({}):\n{}", draft_path.display(), draft::summary(&d)?);
        header
    };
    if let Some(r) = &want_ref {
        if *r != header.iss {
            return Err(format!("the draft is for {}, not {r}: nothing signed", header.iss));
        }
    }
    let mldsa = read_seed_file(&ml_seed)?;

    let confirm = |who: &str| -> Result<(), String> {
        eprintln!("Signing as {who}.");
        if yes {
            return Ok(());
        }
        eprint!("Type yes to sign this draft: ");
        if stdin_line()? != "yes" {
            return Err("not confirmed: nothing signed".into());
        }
        Ok(())
    };

    let signer: Box<dyn CeremonySigner> = if let Some(ed) = &ed_seed {
        let ed = read_seed_file(ed)?;
        let s = SoftwareSigner::from_seeds(&mldsa, &ed, None);
        eprintln!("signer: software seeds (rehearsal), {} (kid {})", s.identity_ref(), hex::encode(s.kid()));
        if s.kid() != header.kid {
            return Err(format!("these seeds are {}, the draft is for {}: nothing signed", s.identity_ref(), header.iss));
        }
        confirm(&s.identity_ref())?;
        Box::new(s)
    } else {
        token_signer(&mldsa, key_id.as_deref(), &header, module, &slot, pin_stdin, go_on_unread, &confirm)?
    };
    drop(mldsa);

    if bundle {
        let statement = draft::sign_bundle_voice(&d, signer.as_ref())?;
        std::fs::write(&out, hex::encode(&statement)).map_err(|e| format!("{}: {e}", out.display()))?;
        eprintln!(
            "signed: the voice verifies under {} ({} bytes); give it to the node's POST /v1/accord/canonical/cosign\nwritten: {}",
            signer.identity_ref(),
            statement.len(),
            out.display()
        );
        return Ok(());
    }
    let (statement, v) = draft::sign(&d, signer.as_ref())?;
    // Hex, as `ciris-server ceremony sign-draft` writes it: the ceremony
    // script posts either tool's file to the node as it stands.
    std::fs::write(&out, hex::encode(&statement)).map_err(|e| format!("{}: {e}", out.display()))?;
    eprintln!(
        "signed: Verify v23.16.0 reads the statement Valid as {} over row {} ({} bytes)\nwritten: {}",
        v.iss,
        hex::encode(v.row_id),
        statement.len(),
        out.display()
    );
    Ok(())
}

/// The holder's YubiKey signer. Before the PIN: the slot's public key read
/// through `ykman` (no PIN) must make, with the ML-DSA half, the key the
/// draft names; then "yes"; then the PIN; then the opened token's key is
/// checked again before anything is signed.
#[cfg(feature = "pkcs11")]
fn token_signer(
    mldsa: &[u8; 32],
    key_id: Option<&str>,
    header: &ciris_genesis_ceremony::draft::Header,
    module: Option<PathBuf>,
    slot: &str,
    pin_stdin: bool,
    go_on_unread: bool,
    confirm: &dyn Fn(&str) -> Result<(), String>,
) -> Result<Box<dyn ciris_genesis_ceremony::signer::CeremonySigner>, String> {
    use ciris_genesis_ceremony::signer::{preflight_token, ykman_version, CeremonySigner, TokenSigner, YKCS11_KNOWN_GOOD, YKMAN_MIN};
    use ciris_verify_core::edition2::{identity_ref, thumbprint};
    let module = module.unwrap_or_else(default_ykcs11_module);
    // Before any PIN (CIRISServer#1045): the tools this sitting needs, stated
    // and checked, and the module and token read with no login.
    let (a, b, c) = YKMAN_MIN;
    match ykman_version() {
        Some(v) if v >= YKMAN_MIN => eprintln!("ykman {}.{}.{} (needs {a}.{b}.{c} or later)", v.0, v.1, v.2),
        Some(v) => {
            return Err(format!(
                "ykman {}.{}.{} cannot read the holders' Ed25519 keys: install ykman {a}.{b}.{c} or later (no PIN attempt was spent)",
                v.0, v.1, v.2
            ))
        },
        None => return Err(format!("ykman does not run: install ykman {a}.{b}.{c} or later (no PIN attempt was spent)")),
    }
    let pre = preflight_token(&module, slot).map_err(|e| {
        format!("{e}: install ykcs11 {YKCS11_KNOWN_GOOD} or later and insert the YubiKey (no PIN attempt was spent)")
    })?;
    eprintln!(
        "ykcs11: {} version {} (known good: {YKCS11_KNOWN_GOOD}); token {}",
        pre.library, pre.library_version, pre.token
    );
    if !pre.eddsa {
        return Err(format!(
            "{} lists no CKM_EDDSA, so it cannot sign with an Ed25519 key: install ykcs11 {YKCS11_KNOWN_GOOD} or later \
             (no PIN attempt was spent)",
            module.display()
        ));
    }
    // The slot's key with no PIN: through ykman, else from the token's own
    // public object.
    match piv_slot_ed25519(slot).or(pre.ed25519) {
        Some(ed) => {
            if let Some((label, _)) = GENESIS_HOLDER_ED25519.iter().find(|(_, k)| *k == b64_encode(&ed)) {
                eprintln!("the YubiKey inserted holds {label}'s genesis key");
                if key_id.is_some_and(|want| want != *label) {
                    return Err(format!(
                        "the YubiKey inserted holds {label}'s key, not {}'s: swap tokens (no PIN attempt was spent)",
                        key_id.unwrap_or_default()
                    ));
                }
            }
            let split = ciris_crypto::composite::SplitCompositeSigner::new(mldsa, &ed)
                .map_err(|e| format!("pair the two halves: {e}"))?;
            let kid = thumbprint(split.public_key());
            eprintln!("signer: YubiKey slot {slot} + ML-DSA-65 seed: {} (kid {})", identity_ref(&kid), hex::encode(kid));
            if kid != header.kid {
                return Err(format!(
                    "the inserted YubiKey and this ML-DSA seed are {}, the draft is for {}: wrong token or wrong \
                     seed file (no PIN attempt was spent)",
                    identity_ref(&kid),
                    header.iss
                ));
            }
        },
        // On 2026-12-20 an old ykman could not read the slot and the tool went
        // on to the PIN. It stops here now unless told to go on.
        None if go_on_unread => eprintln!(
            "(slot {slot} could not be read without a PIN; going on as asked: the key is checked against the draft \
             after the PIN, before anything is signed)"
        ),
        None => {
            return Err(format!(
                "slot {slot}'s key could not be read without a PIN (neither ykman nor ykcs11 read it), so the token \
                 cannot be checked against the draft before the PIN: stopping (no PIN attempt was spent). Pass \
                 --go-on-unread-slot to go on; the key is then checked after the PIN"
            ))
        },
    }
    confirm(&format!("{}{}", key_id.map(|k| format!("{k}, ")).unwrap_or_default(), header.iss))?;
    let pin = read_pin(pin_stdin)?;
    eprintln!("opening the YubiKey ({}); touch it when it blinks", module.display());
    let s = TokenSigner::open(&module, slot, pin, mldsa)?;
    if s.kid() != header.kid {
        return Err(format!(
            "the YubiKey and this ML-DSA seed are {}, the draft is for {}: nothing signed",
            s.identity_ref(),
            header.iss
        ));
    }
    Ok(Box::new(s))
}

#[cfg(not(feature = "pkcs11"))]
fn token_signer(
    _mldsa: &[u8; 32],
    _key_id: Option<&str>,
    _header: &ciris_genesis_ceremony::draft::Header,
    _module: Option<PathBuf>,
    _slot: &str,
    _pin_stdin: bool,
    _go_on_unread: bool,
    _confirm: &dyn Fn(&str) -> Result<(), String>,
) -> Result<Box<dyn ciris_genesis_ceremony::signer::CeremonySigner>, String> {
    Err("this build has no PKCS#11 signer (build with the default `pkcs11` feature)".into())
}

/// `voice-draft`: the further-voice draft of a signed row for the next holder.
fn voice_draft(args: &[String]) -> Result<(), String> {
    use ciris_genesis_ceremony::draft;
    let (mut statement, mut voicer, mut out) = (None, None, None);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = || it.next().cloned().ok_or(format!("{a} needs a value"));
        match a.as_str() {
            "--statement" => statement = Some(PathBuf::from(val()?)),
            "--voicer" => voicer = Some(val()?),
            "--out" => out = Some(PathBuf::from(val()?)),
            other => return Err(format!("unknown argument {other}")),
        }
    }
    let (Some(statement), Some(voicer), Some(out)) = (statement, voicer, out) else {
        return Err("usage: genesis-ceremony voice-draft --statement FILE --voicer IDENTITY_REF --out DRAFT.json".into());
    };
    if out.exists() {
        return Err(format!("{} exists; not overwritten", out.display()));
    }
    let d = draft::voice_draft(&draft::read_statement(&statement)?, &voicer)?;
    std::fs::write(&out, draft::json_of_draft(&d)).map_err(|e| format!("{}: {e}", out.display()))?;
    eprintln!("THE FURTHER VOICE ({}):\n{}written: {}", statement.display(), draft::summary(&d)?, out.display());
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first() else { return usage() };
    let res = match cmd.as_str() {
        #[cfg(feature = "dry-run")]
        "dry-run" => dry_run(&args[1..]),
        "amend" => amend(&args[1..]),
        "sign-draft" => sign_draft(&args[1..]),
        "voice-draft" => voice_draft(&args[1..]),
        "sign-amend" => sign_amend(&args[1..]),
        "check-amend" => check_amend(&args[1..]),
        _ => return usage(),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("genesis-ceremony: {e}");
            ExitCode::FAILURE
        },
    }
}
