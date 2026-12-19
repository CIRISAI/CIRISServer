//! The dry run: the whole of steps 1 to 4 under freshly generated SOFTWARE
//! test keys and a MOCK Yubico attestation root, written in the package
//! layout, then read back through CIRISVerify. Never real keys.
//!
//! The mock root is CIRISVerify's `test_support::MockYubicoCa`: its chains are
//! inert against the baked Yubico roots, so nothing a dry run mints can seat a
//! holder for a production reader. The dry run writes the mock root's DER next
//! to the package (`DRY-RUN-mock-attestation-root.der`) so a reader can be
//! pointed at it; no private key or seed is ever written.

use std::collections::BTreeSet;
use std::path::Path;

use crate::ceremony::{Ceremony, CeremonyError, HolderInput, SeatInput, Terms, Transport};
use crate::check::{self, Checked};
use crate::package;
use crate::signer::{CeremonySigner, Custody, SoftwareSigner};
use ciris_crypto::composite::CompositeSigningKey;
use ciris_crypto::xwing::XWingSecretKey;
use ciris_verify_core::accord_custody_attestation::test_support::MockYubicoCa;
use ciris_verify_core::edition2::fedcode::Hint;
use ciris_verify_core::edition2::Digest32;
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

/// The dry run's parameters.
#[derive(Debug, Clone)]
pub struct DryRun {
    /// The lineage name. The default is NOT the production lineage's.
    pub family_key_id: String,
    /// Holder names.
    pub holders: Vec<String>,
    /// Seats: name and tcp dial hints (host, port), most preferred first.
    pub seats: Vec<(String, Vec<(String, u16)>)>,
    /// `asserted_at` of every statement; `None`: now.
    pub t0_ms: Option<u64>,
    /// The charter's scope.
    pub scope: Vec<String>,
    /// Commitments of earlier bundles that must not return.
    pub prior_commitments: BTreeSet<Digest32>,
    /// Also mint an amend over the genesis (signed by a strict majority of
    /// its holders only), written to `<out>/amend/`.
    pub amend: Option<AmendPlan>,
}

/// The dry run's amend: a charter change signed by the first holders, as
/// many as the genesis's strict majority (A1 and B1 of three).
#[derive(Debug, Clone, Default)]
pub struct AmendPlan {
    /// Scopes to add (for example `sub_delegation`).
    pub add_scope: Vec<String>,
}

impl Default for DryRun {
    fn default() -> Self {
        Self {
            family_key_id: "dry-run-accord".into(),
            holders: vec!["A1".into(), "B1".into(), "C1".into()],
            seats: vec![(
                "canonical-1".into(),
                vec![("seat1.genesis.example.net".into(), 4242), ("192.0.2.10".into(), 4242)],
            )],
            t0_ms: None,
            // The scope set of the 21-Nov charter.
            scope: [
                "assure:age",
                "infra:serve",
                "infra:attest",
                "infra:detect",
                "assure:capacity",
                "infra:attest_assurance",
            ]
            .iter()
            .map(|s| (*s).to_owned())
            .collect(),
            prior_commitments: BTreeSet::new(),
            amend: None,
        }
    }
}

/// What a dry run produced.
pub struct DryRunOutput {
    /// The ceremony, at stage Bundle.
    pub ceremony: Ceremony,
    /// What Verify read.
    pub checked: Checked,
    /// The mock attestation root's DER.
    pub mock_root_der: Vec<u8>,
    /// The amend and Verify's placement of it, where one was asked for.
    pub amend: Option<(crate::amend::Amend, ciris_verify_core::edition2::genesis::GenesisPlacement)>,
    /// The holders' software TEST keys, in memory only unless the caller
    /// writes them (`write_rehearsal_key`), so a test can drive further amends over this genesis.
    pub holder_signers: Vec<SoftwareSigner>,
    /// The same keys' seeds, `(ml-dsa-65, ed25519)` in holder order, so a
    /// rehearsal can sign each holder's part in its own process.
    pub holder_seeds: Vec<(Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>)>,
    /// The mock CA, so a test can attest an added holder under the same root.
    pub ca: MockYubicoCa,
}

/// Write one rehearsal key as `<name>.mldsa65.seed`, `<name>.ed25519.seed`
/// and `<name>.public.json` (the public halves and the identity reference).
/// THROWAWAY keys only: nothing this tool mints for production reaches here.
///
/// # Errors
/// I/O.
pub fn write_rehearsal_key(dir: &Path, name: &str, mldsa: &[u8; 32], ed: &[u8; 32]) -> Result<(), String> {
    let io = |e: std::io::Error| format!("{}: {e}", dir.display());
    std::fs::create_dir_all(dir).map_err(io)?;
    let signer = SoftwareSigner::from_seeds(mldsa, ed, None);
    let pk = signer.public_key().as_bytes().to_vec();
    let (ml_pk, ed_pk) = pk.split_at(pk.len() - 32);
    let public = serde_json::json!({
        "identity_ref": signer.identity_ref(),
        "mldsa65_pub_hex": hex::encode(ml_pk),
        "ed25519_pub_hex": hex::encode(ed_pk),
    });
    std::fs::write(dir.join(format!("{name}.mldsa65.seed")), mldsa).map_err(io)?;
    std::fs::write(dir.join(format!("{name}.ed25519.seed")), ed).map_err(io)?;
    std::fs::write(dir.join(format!("{name}.public.json")), public.to_string()).map_err(io)
}

/// Fresh throwaway keys for a rehearsal's owner and pipeline.
///
/// # Errors
/// I/O.
pub fn write_fresh_rehearsal_keys(dir: &Path, names: &[&str]) -> Result<(), String> {
    names.iter().try_for_each(|n| write_rehearsal_key(dir, n, &seed(), &seed()))
}

fn seed() -> Zeroizing<[u8; 32]> {
    let mut s = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut s[..]);
    s
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after 1970")
        .as_millis() as u64
}

fn transport() -> Transport {
    let x = x25519_dalek::StaticSecret::from(*seed());
    let ed = ed25519_dalek::SigningKey::from_bytes(&seed());
    let transit = XWingSecretKey::from_seed(*seed()).public_key();
    let onion = XWingSecretKey::from_seed(*seed()).public_key();
    Transport {
        app_name: "ciris.federation".into(),
        aspects: vec!["serve".into()],
        reticulum_x25519_pubkey: *x25519_dalek::PublicKey::from(&x).as_bytes(),
        reticulum_ed25519_pubkey: ed.verifying_key().to_bytes(),
        transit_xwing_pubkey: transit.as_bytes().to_vec(),
        onion_hop_xwing_pubkey: onion.as_bytes().to_vec(),
    }
}

/// Run steps 1 to 4 under fresh software keys, check the result through
/// Verify, and, where `out` is given, write the package there.
///
/// # Errors
/// A ceremony refusal, a check failure, or I/O.
pub fn run(p: &DryRun, out: Option<&Path>) -> Result<DryRunOutput, String> {
    let ca = MockYubicoCa::new();
    let t0 = p.t0_ms.unwrap_or_else(now_ms);

    // The holders' genesis keys: Ed25519 attested by the mock CA (its 9c leaf
    // attests exactly this Ed25519 key), ML-DSA-65 apart.
    let holder_seeds: Vec<_> = p.holders.iter().map(|_| (seed(), seed())).collect();
    let holder_signers: Vec<SoftwareSigner> = p
        .holders
        .iter()
        .zip(&holder_seeds)
        .map(|(name, (ml, ed))| {
            let m = ca.attest_member(**ed, name);
            let mut chain = vec![m.attest_9c_der.clone()];
            chain.extend(m.chain_ders.iter().cloned());
            SoftwareSigner::from_seeds(
                ml,
                ed,
                Some(Custody {
                    hardware_class: "YubiKey_5_FIPS".into(),
                    pq_custody: "removable_offline".into(),
                    chain,
                }),
            )
        })
        .collect();
    // Each holder's recovery key: only its public half is kept.
    let recovery_keys: Vec<_> = p
        .holders
        .iter()
        .map(|_| CompositeSigningKey::from_seeds(&seed(), &seed()).public_key().clone())
        .collect();
    let seat_signers: Vec<SoftwareSigner> =
        p.seats.iter().map(|_| SoftwareSigner::from_seeds(&seed(), &seed(), None)).collect();

    let mut c = Ceremony::open(Terms {
        family_key_id: p.family_key_id.clone(),
        t0_ms: t0,
        scope: p.scope.clone(),
        halt_fuse_secs: 86_400,
        halt_validity_ms: 31_536_000_000,
        seat_validity_ms: 31_536_000_000,
        prior_commitments: p.prior_commitments.clone(),
    })
    .map_err(|e: CeremonyError| e.0)?;

    let holders: Vec<HolderInput<'_>> = p
        .holders
        .iter()
        .zip(&holder_signers)
        .zip(&recovery_keys)
        .map(|((name, s), rk)| HolderInput {
            name: name.clone(),
            signer: s,
            recovery_key: rk.clone(),
        })
        .collect();
    c.step1_holder_records(&holders).map_err(|e| e.0)?;

    let seats: Vec<SeatInput<'_>> = p
        .seats
        .iter()
        .zip(&seat_signers)
        .map(|((name, hints), s)| SeatInput {
            name: name.clone(),
            signer: s,
            transport: transport(),
            dial_hints: hints
                .iter()
                .map(|(host, port)| Hint::Tcp {
                    host: host.clone(),
                    port: *port,
                })
                .collect(),
        })
        .collect();
    c.step2_seats(&seats).map_err(|e| e.0)?;

    for s in &holder_signers {
        let mut nonce = [0u8; 32];
        OsRng.fill_bytes(&mut nonce);
        c.step3_halt(s, nonce).map_err(|e| e.0)?;
    }
    for s in &holder_signers {
        c.step4_voice(s).map_err(|e| e.0)?;
    }

    let roots = check::store_of(ca.root_der());
    let kids = holder_signers.iter().map(CeremonySigner::kid).collect();
    let checked = check::check(&c.voices(), &c.named_rows(), &c.halts(), &kids, &roots)?;

    let amend = match &p.amend {
        None => None,
        Some(plan) => {
            let pred = &checked.placement;
            let n = crate::amend::count_needed(pred);
            let signers: Vec<&dyn CeremonySigner> =
                holder_signers.iter().take(n).map(|s| s as &dyn CeremonySigner).collect();
            let changes = crate::amend::Changes { add_scope: plan.add_scope.clone(), ..Default::default() };
            let a = crate::amend::mint(pred, &changes, &signers, t0 + 1000, &[], 31_536_000_000, || {
                let mut n = [0u8; 32];
                OsRng.fill_bytes(&mut n);
                n
            })?;
            let placed = crate::amend::check(&a, pred, &c.named_rows(), &roots)?;
            Some((a, placed))
        },
    };

    if let Some(out) = out {
        package::write(out, &c, &checked, true).map_err(|e| e.to_string())?;
        std::fs::write(out.join("DRY-RUN-mock-attestation-root.der"), ca.root_der()).map_err(|e| e.to_string())?;
        if let Some((a, _)) = &amend {
            crate::amend::write(&out.join("amend"), a, &checked.placement).map_err(|e| e.to_string())?;
        }
    }
    Ok(DryRunOutput {
        ceremony: c,
        checked,
        mock_root_der: ca.root_der().to_vec(),
        amend,
        holder_signers,
        holder_seeds,
        ca,
    })
}
