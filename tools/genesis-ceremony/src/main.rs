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
         [--seat NAME=HOST:PORT[,HOST:PORT...]]... [--t0-ms MS] [--prior-key-material FILE]..."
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
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first() else { return usage() };
    let res = match cmd.as_str() {
        #[cfg(feature = "dry-run")]
        "dry-run" => dry_run(&args[1..]),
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
