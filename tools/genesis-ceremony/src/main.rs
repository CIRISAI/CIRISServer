//! `genesis-ceremony`: the ceremony's command line.
//!
//! ```text
//! genesis-ceremony dry-run --out DIR [--family ID] [--holders A1,B1,C1]
//!                          [--seat NAME=HOST:PORT[,HOST:PORT...]]... [--t0-ms MS]
//!                          [--prior-key-material key_material.json]...
//! ```
//!
//! `dry-run` mints steps 1 to 4 under fresh SOFTWARE test keys and a MOCK
//! attestation root, reads the result back through CIRISVerify v23.8.0, and
//! writes it in the 21-Nov package layout. There is no hardware subcommand in
//! this build (see `signer.rs`).

use std::path::PathBuf;
use std::process::ExitCode;

fn usage() -> ExitCode {
    eprintln!(
        "usage: genesis-ceremony dry-run --out DIR [--family ID] [--holders A1,B1,C1] \
         [--seat NAME=HOST:PORT[,HOST:PORT...]]... [--t0-ms MS] [--prior-key-material FILE]... [--amend-add-scope S]...\n       \
         genesis-ceremony amend --predecessor PACKAGE_DIR --out DIR --add-scope S [--root DER] [--t1-ms MS] [--known-successor DIR]..."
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
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = || it.next().cloned().ok_or(format!("{a} needs a value"));
        match a.as_str() {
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
fn amend(args: &[String]) -> Result<(), String> {
    use ciris_genesis_ceremony::amend::{count_needed, successor_payload};
    use ciris_genesis_ceremony::check::store_of;
    use ciris_verify_core::edition2::genesis::{read_genesis_bundles, Anchor, GenesisInput, GenesisVerdict};
    let (mut pred_dir, mut out, mut root, mut t1) = (None, None, None, None);
    let mut add_scope: Vec<String> = Vec::new();
    let mut known: Vec<(String, String)> = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = || it.next().cloned().ok_or(format!("{a} needs a value"));
        match a.as_str() {
            "--predecessor" => pred_dir = Some(PathBuf::from(val()?)),
            "--out" => out = Some(PathBuf::from(val()?)),
            "--root" => root = Some(PathBuf::from(val()?)),
            "--add-scope" => add_scope.push(val()?),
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
    let loaded = ciris_genesis_ceremony::package::load(&pred_dir)?;
    let roots = match &root {
        Some(r) => store_of(&std::fs::read(r).map_err(|e| format!("{}: {e}", r.display()))?),
        None => ciris_verify_core::trust_anchor_store::baked::default_store(),
    };
    let kids = loaded.terms["holders"]
        .as_array()
        .ok_or("terms.json: no holders")?
        .iter()
        .map(|h| {
            h["identity_ref"]
                .as_str()
                .and_then(ciris_verify_core::edition2::identity_ref_thumbprint)
                .ok_or("terms.json: a holder's identity_ref")
        })
        .collect::<Result<_, _>>()?;
    let anchor = Anchor::Thumbprints(kids);
    let r = read_genesis_bundles(&GenesisInput {
        statements: &loaded.voices,
        rows: &loaded.rows,
        anchor: Some(&anchor),
        predecessors: &[],
        attestation_roots: &roots,
    });
    let pred = match r.bundles.as_slice() {
        [b] => match &b.verdict {
            GenesisVerdict::Valid(p) => (**p).clone(),
            other => return Err(format!("the predecessor is not Valid: {other:?}")),
        },
        _ => return Err(format!("{} bundles in the predecessor package", r.bundles.len())),
    };
    // Rule 4: one successor per predecessor.
    if let Some((_, other)) = known.iter().find(|(prev, _)| *prev == hex::encode(pred.object_id)) {
        return Err(format!("a successor of this predecessor already exists ({other}); a second would fork the lineage"));
    }
    if out.join("successor-terms.json").exists() {
        return Err(format!("{} already holds a successor; it is not overwritten", out.display()));
    }
    let t1 = t1.unwrap_or_else(|| {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("time").as_millis() as u64
    });
    let payload = successor_payload(&pred, &add_scope, t1)?;
    std::fs::create_dir_all(&out).map_err(|e| e.to_string())?;
    let bytes = ciris_verify_core::cde::encode(&payload);
    std::fs::write(out.join("successor-payload.cbor"), &bytes).map_err(|e| e.to_string())?;
    let oid = ciris_verify_core::edition2::object_id("ceg-genesis-bundle/2", None, &bytes);
    let terms = serde_json::json!({
        "prev": hex::encode(pred.object_id),
        "version": pred.version + 1,
        "family_key_id": pred.family_key_id,
        "asserted_at_ms": t1,
        "bundle_object_id": hex::encode(oid),
        "count": {"holders": pred.holders.len(), "needed": count_needed(&pred)},
        "payload": ciris_genesis_ceremony::package::json_of(&payload),
        "signed": false,
    });
    std::fs::write(out.join("successor-terms.json"), serde_json::to_string_pretty(&terms).expect("json") + "\n")
        .map_err(|e| e.to_string())?;
    println!(
        "predecessor {} reads Valid; successor version {} object id {} needs {} of {} holders under the keys it seats",
        hex::encode(pred.object_id), pred.version + 1, hex::encode(oid), count_needed(&pred), pred.holders.len()
    );
    println!("UNSIGNED: signing needs the hardware signer (not built). Payload: {}", out.join("successor-payload.cbor").display());
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first() else { return usage() };
    let res = match cmd.as_str() {
        #[cfg(feature = "dry-run")]
        "dry-run" => dry_run(&args[1..]),
        "amend" => amend(&args[1..]),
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
