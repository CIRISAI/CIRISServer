//! The tool's own acceptance check, run on its output before anything is
//! written: the bundle through CIRISVerify v23.8.0's genesis reader under a
//! thumbprint anchor, every halt through its invocation reader against the
//! roster that bundle seats, and every binding through its seat rule.

use std::collections::{BTreeMap, BTreeSet};

use ciris_verify_core::accord_custody_attestation::verify_yubikey_piv_attestation;
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::accord_halt::{verify_invocation_row, HaltReading, HaltRoster, InvokeKind};
use ciris_verify_core::edition2::genesis::{
    read_genesis_bundles, Anchor, GenesisInput, GenesisPlacement, GenesisVerdict,
};
use ciris_verify_core::edition2::keys::check_key_record;
use ciris_verify_core::edition2::Digest32;
use ciris_verify_core::trust_anchor_store::{environments, single, Purpose, TrustAnchorStore};

/// A trust store holding one attestation root (the dry run's mock root, or a
/// root a test supplies).
#[must_use]
pub fn store_of(root_der: &[u8]) -> TrustAnchorStore {
    TrustAnchorStore::new().with_store(single(
        environments::YUBIKEY_PIV,
        Purpose::KeyAttestation,
        vec![root_der.to_vec()],
    ))
}

/// What the check found.
#[derive(Debug, Clone)]
pub struct Checked {
    /// The Valid placement.
    pub placement: GenesisPlacement,
    /// Each holder's device serial, as its verified custody leaf names it
    /// (`None`: the leaf names no device).
    pub device_serials: BTreeMap<String, Option<u32>>,
}

/// Read the bundle and check every object of the ceremony.
///
/// # Errors
/// A description of the first thing that does not hold.
pub fn check(
    voices: &[Vec<u8>],
    rows: &BTreeMap<Digest32, Vec<u8>>,
    halts: &[Vec<u8>],
    holder_kids: &BTreeSet<Digest32>,
    roots: &TrustAnchorStore,
) -> Result<Checked, String> {
    let anchor = Anchor::Thumbprints(holder_kids.clone());
    let reading = read_genesis_bundles(&GenesisInput {
        statements: voices,
        rows,
        anchor: Some(&anchor),
        predecessors: &[],
        attestation_roots: roots,
    });
    if !reading.refused.is_empty() {
        return Err(format!("statements refused before grouping: {:?}", reading.refused));
    }
    let [b] = reading.bundles.as_slice() else {
        return Err(format!("{} objects, want one bundle", reading.bundles.len()));
    };
    if !b.refused.is_empty() {
        return Err(format!("bundle statements refused: {:?}", b.refused));
    }
    let p = match &b.verdict {
        GenesisVerdict::Valid(p) => (**p).clone(),
        other => return Err(format!("the bundle is not Valid: {other:?}")),
    };
    if p.counted.len() != p.holders.len() {
        return Err("not every holder's statement counted".into());
    }

    // Every halt, against the roster of the bundle it will be read under.
    let roster = HaltRoster::from_placement(&p);
    let mut halted = BTreeSet::new();
    for h in halts {
        match verify_invocation_row(h, &roster) {
            HaltReading::Valid(r) if r.kind() == InvokeKind::Constitutional => {
                if !halted.insert(r.author().to_owned()) {
                    return Err(format!("two halts by {}", r.author()));
                }
            },
            HaltReading::Valid(_) => return Err("a halt that is not constitutional".into()),
            other => return Err(format!("a halt does not verify under the first bundle's roster: {other:?}")),
        }
    }
    let seated: BTreeSet<String> = p.holders.iter().map(|h| h.identity_ref.clone()).collect();
    if halted != seated {
        return Err("not every seated holder has exactly one pre-signed halt".into());
    }

    // Each holder's device serial, from its verified leaf; no two alike.
    let mut device_serials = BTreeMap::new();
    for h in &p.holders {
        let bytes = &rows[&h.record];
        let Ok(Value::Tag(18, inner)) = cde::decode(bytes) else {
            return Err("a holder record is not COSE_Sign1".into());
        };
        let payload = inner.as_array().and_then(|a| a[2].as_bytes()).ok_or("holder record payload")?;
        let rec = check_key_record(&cde::decode(payload).map_err(|e| format!("{e:?}"))?)
            .map_err(|e| e.token().to_owned())?;
        let (leaf, above) = rec.chain.split_first().ok_or("no chain")?;
        let above: Vec<&[u8]> = above.iter().map(Vec::as_slice).collect();
        let mut serial = None;
        let mut ok = false;
        for root in roots.resolve_x509(Purpose::KeyAttestation, environments::YUBIKEY_PIV) {
            if let Ok(v) = verify_yubikey_piv_attestation(leaf, &above, root, rec.key.ed25519_half()) {
                serial = v.serial;
                ok = true;
                break;
            }
        }
        if !ok {
            return Err(format!("holder {}: custody chain does not verify", h.identity_ref));
        }
        device_serials.insert(h.identity_ref.clone(), serial);
    }
    let named: Vec<u32> = device_serials.values().flatten().copied().collect();
    if named.iter().collect::<BTreeSet<_>>().len() != named.len() {
        return Err("two holders name one device".into());
    }
    Ok(Checked {
        placement: p,
        device_serials,
    })
}
