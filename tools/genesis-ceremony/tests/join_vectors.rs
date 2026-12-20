//! CIRISVerify v23.16.0's own acceptance vectors for the genesis reader the
//! tool's output must satisfy: `genesis_join_v2.json` and its four pool
//! files, vendored byte for byte from
//! `src/ciris-verify-core/tests/vectors/edition2/genesis/` at tag v23.16.0
//! and pinned by SHA-256 (the same pins Verify's `join_cases` test carries).
//! Each case is replayed through `read_genesis_bundles`, and each must give
//! the verdict it declares: valid (with its placement), invalid (with its
//! detail), waiting (on what it names) or concludes nothing (with its token).
//! The replay is a port of Verify's `genesis_bundle_v6_vectors.rs::replay`.

use std::collections::BTreeMap;

use ciris_verify_core::edition2::genesis::{
    read_genesis_bundles, Anchor, GenesisInput, GenesisPlacement, GenesisVerdict, Predecessor,
    GENESIS_BUNDLE_MALFORMED,
};
use ciris_verify_core::edition2::{thumbprint, Digest32};
use ciris_verify_core::trust_anchor_store::{environments, single, Purpose, TrustAnchorStore};
use serde_json::Value as J;

const FILES: [(&str, &str); 5] = [
    (
        include_str!("vectors/genesis_join_v2.json"),
        "677bf0a50256332654f21a2d12f322224212bc33f58ce36499bb426207d55d49",
    ),
    (
        include_str!("vectors/pool_join_v2_0.json"),
        "90a644a65f31c218c3bbb217efc775fc5cf966959f334b485c9ab254fb0d6665",
    ),
    (
        include_str!("vectors/pool_join_v2_1.json"),
        "b221483352a1c8182bf624ce8b631ebd0245110b14017f0c18d52857eb02719d",
    ),
    (
        include_str!("vectors/pool_join_v2_2.json"),
        "a890c6e6b257c267056df6fb9985a3afe9e88244e8d739bc1aad7be6d195a721",
    ),
    (
        include_str!("vectors/pool_join_v2_3.json"),
        "b1f67c5c25c4132e93bfd87b07dfe7f17baa6ad0992d0893fdf956ce7585b629",
    ),
];

fn sha_hex(b: &[u8]) -> String {
    use sha2::Digest as _;
    hex::encode(sha2::Sha256::digest(b))
}

fn hex32(s: &str) -> Digest32 {
    hex::decode(s).unwrap().try_into().unwrap()
}

fn h(d: &Digest32) -> String {
    hex::encode(d)
}

fn strs(v: &J) -> Vec<String> {
    v.as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_owned()).collect()
}

fn store(root_hex: &str) -> TrustAnchorStore {
    TrustAnchorStore::new().with_store(single(
        environments::YUBIKEY_PIV,
        Purpose::KeyAttestation,
        vec![hex::decode(root_hex).unwrap()],
    ))
}

fn pool(f: &J, k: &J) -> Vec<u8> {
    hex::decode(f["pool"][k.as_str().unwrap()].as_str().unwrap()).unwrap()
}

fn anchor(a: &J) -> Option<Anchor> {
    if a.is_null() {
        return None;
    }
    if let Some(t) = a.get("thumbprints") {
        return Some(Anchor::Thumbprints(
            t.as_array().unwrap().iter().map(|x| hex32(x.as_str().unwrap())).collect(),
        ));
    }
    Some(Anchor::ObjectId(hex32(a["object_id"].as_str().unwrap())))
}

fn check_placement(id: &str, p: &GenesisPlacement, e: &J) {
    assert_eq!(u64::from(p.version), e["version"].as_u64().unwrap(), "{id}");
    assert_eq!(p.asserted_at, e["asserted_at"].as_u64().unwrap(), "{id}");
    assert_eq!(p.family_key_id, e["family_key_id"].as_str().unwrap(), "{id}");
    assert_eq!(p.prev.map(|d| h(&d)), e["prev"].as_str().map(str::to_owned), "{id}");
    assert_eq!(u64::from(p.charter.halt_fuse()), e["halt_fuse"].as_u64().unwrap(), "{id}");
    assert_eq!(p.charter.scope, strs(&e["scope"]), "{id}");
    assert_eq!(p.counted, strs(&e["counted"]), "{id}: counted");
    assert_eq!(h(&p.object_id), e["object_id"].as_str().unwrap(), "{id}");
    assert_eq!(p.recovered.as_deref(), e["recovered"].as_str(), "{id}: recovered");
    assert_eq!(p.spent_commitments.iter().map(h).collect::<Vec<_>>(), strs(&e["spent_commitments"]), "{id}");
    assert_eq!(p.lineage_commitments.iter().map(h).collect::<Vec<_>>(), strs(&e["lineage_commitments"]), "{id}");
    let retired: BTreeMap<String, Vec<String>> =
        p.retired_holder_keys.iter().map(|(k, v)| (k.clone(), v.iter().map(h).collect())).collect();
    let want: BTreeMap<String, Vec<String>> = e["retired_holder_keys"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.clone(), strs(v)))
        .collect();
    assert_eq!(retired, want, "{id}: retired holder keys");
    if let Some(w) = e.get("further_prev") {
        assert_eq!(p.further_prev.iter().map(h).collect::<Vec<_>>(), strs(w), "{id}: further_prev");
    }
    if let Some(w) = e.get("past") {
        assert_eq!(p.past.iter().map(h).collect::<Vec<_>>(), strs(w), "{id}: past");
    }
    if let Some(w) = e.get("recovery_retired_keys") {
        let got: BTreeMap<String, Vec<String>> =
            p.recovery_retired_keys.iter().map(|(k, v)| (k.clone(), v.iter().map(h).collect())).collect();
        assert_eq!(serde_json::to_value(got).unwrap(), *w, "{id}: recovery-retired keys");
    }
    let eh = e["holders"].as_array().unwrap();
    assert_eq!(p.holders.len(), eh.len(), "{id}");
    for (x, y) in p.holders.iter().zip(eh) {
        assert_eq!(x.identity_ref, y["identity_ref"].as_str().unwrap(), "{id}");
        assert_eq!(h(&x.kid), y["kid"].as_str().unwrap(), "{id}");
        assert_eq!(h(&thumbprint(&x.key)), y["kid"].as_str().unwrap(), "{id}");
        assert_eq!(h(&x.record), y["record"].as_str().unwrap(), "{id}");
        assert_eq!(h(&x.recovery_commitment), y["recovery_commitment"].as_str().unwrap(), "{id}");
        assert_eq!(x.hardware_class, y["hardware_class"].as_str().unwrap(), "{id}");
        assert_eq!(x.pq_custody.as_str(), y["pq_custody"].as_str().unwrap(), "{id}");
    }
    let es = e["seats"].as_array().unwrap();
    assert_eq!(p.seats.len(), es.len(), "{id}");
    for (x, y) in p.seats.iter().zip(es) {
        assert_eq!(x.identity_ref, y["identity_ref"].as_str().unwrap(), "{id}");
        assert_eq!(h(&x.kid), y["kid"].as_str().unwrap(), "{id}");
        assert_eq!(h(&x.record), y["record"].as_str().unwrap(), "{id}");
        assert_eq!(h(&x.binding), y["binding"].as_str().unwrap(), "{id}");
        assert_eq!(x.valid_until, y["valid_until"].as_u64().unwrap(), "{id}");
        assert_eq!(sha_hex(&x.transit_xwing_pubkey), y["transit_xwing_pubkey_sha256"].as_str().unwrap(), "{id}");
        assert_eq!(sha_hex(&x.onion_hop_xwing_pubkey), y["onion_hop_xwing_pubkey_sha256"].as_str().unwrap(), "{id}");
    }
    let ew = e.get("transparency_services").or_else(|| e.get("witnesses")).and_then(J::as_array).unwrap();
    assert_eq!(p.transparency_services.len(), ew.len(), "{id}");
}

fn refused(v: &[ciris_verify_core::edition2::genesis::RefusedStatement]) -> Vec<(usize, &'static str)> {
    v.iter().map(|r| (r.index, r.fault.token())).collect()
}

fn want_refused(v: &J) -> Vec<(usize, String)> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|r| (r["index"].as_u64().unwrap() as usize, r["fault"].as_str().unwrap().to_owned()))
        .collect()
}

#[test]
fn genesis_join_v2_vectors_give_their_declared_verdicts() {
    for (text, sha) in FILES {
        assert_eq!(sha_hex(text.as_bytes()), sha, "a vendored vector file moved");
    }
    let mut f: J = serde_json::from_str(FILES[0].0).unwrap();
    let mut pool_map = serde_json::Map::new();
    for (part, _) in &FILES[1..] {
        let J::Object(m) = serde_json::from_str::<J>(part).unwrap() else { panic!("a pool file is a map") };
        pool_map.extend(m);
    }
    f["pool"] = J::Object(pool_map);
    let roots = store(f["attestation_root_der"].as_str().unwrap());

    let mut valid: BTreeMap<String, Vec<GenesisPlacement>> = BTreeMap::new();
    let mut tally: BTreeMap<&str, usize> = BTreeMap::new();
    let cases = f["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 47, "genesis_join_v2 carries 47 cases");
    for c in cases {
        let id = c["id"].as_str().unwrap();
        let statements: Vec<Vec<u8>> = c["statements"].as_array().unwrap().iter().map(|k| pool(&f, k)).collect();
        let rows: BTreeMap<Digest32, Vec<u8>> = c["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| (hex32(r["id"].as_str().unwrap()), pool(&f, &r["statement"])))
            .collect();
        let anchor = anchor(&c["anchor"]);
        let prev_placements: Vec<GenesisPlacement> = c["predecessors"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|p| p.get("case"))
            .flat_map(|k| valid[k.as_str().unwrap()].clone())
            .collect();
        let mut preds: Vec<Predecessor<'_>> = prev_placements.iter().map(Predecessor::Valid).collect();
        for p in c["predecessors"].as_array().unwrap() {
            if let Some(n) = p.get("not_valid") {
                preds.push(Predecessor::NotValid(hex32(n.as_str().unwrap())));
            }
        }
        let reading = read_genesis_bundles(&GenesisInput {
            statements: &statements,
            rows: &rows,
            anchor: anchor.as_ref(),
            predecessors: &preds,
            attestation_roots: &roots,
        });
        let got_top: Vec<(usize, String)> =
            refused(&reading.refused).into_iter().map(|(i, t)| (i, t.to_owned())).collect();
        assert_eq!(got_top, want_refused(&c["top_refused"]), "{id}: statements refused before grouping");
        let expect = c["expect"].as_array().unwrap();
        assert_eq!(reading.bundles.len(), expect.len(), "{id}: objects");
        let mut here = Vec::new();
        for (b, e) in reading.bundles.iter().zip(expect) {
            assert_eq!(h(&b.object_id), e["object_id"].as_str().unwrap(), "{id}: object id");
            let got: Vec<(usize, String)> = refused(&b.refused).into_iter().map(|(i, t)| (i, t.to_owned())).collect();
            assert_eq!(got, want_refused(&e["refused"]), "{id}: refused statements");
            let declared = e["verdict"].as_str().unwrap();
            match (declared, &b.verdict) {
                ("valid", GenesisVerdict::Valid(p)) => {
                    check_placement(id, p, &e["placement"]);
                    here.push((**p).clone());
                },
                ("invalid", GenesisVerdict::Invalid(m)) => {
                    assert_eq!(e["token"], GENESIS_BUNDLE_MALFORMED, "{id}");
                    assert_eq!(m.reason(), e["detail"].as_str().unwrap(), "{id}: {m:?}");
                },
                ("waiting", GenesisVerdict::Waiting(w)) => {
                    let ew = &e["waiting"];
                    assert_eq!(w.rows.iter().map(h).collect::<Vec<_>>(), strs(&ew["rows"]), "{id}: rows");
                    assert_eq!(w.kids.iter().map(h).collect::<Vec<_>>(), strs(&ew["kids"]), "{id}: kids");
                    assert_eq!(w.prev.map(|d| h(&d)), ew["prev"].as_str().map(str::to_owned), "{id}: prev");
                    let ef = ew.get("further_prev").map(strs).unwrap_or_default();
                    assert_eq!(w.further_prev.iter().map(h).collect::<Vec<_>>(), ef, "{id}: further_prev");
                },
                ("nothing", GenesisVerdict::Nothing(i)) => {
                    assert_eq!(i.token(), e["token"].as_str().unwrap(), "{id}: {i:?}");
                    assert_eq!(i.detail(), e["detail"].as_str(), "{id}: {i:?}");
                },
                (want, got) => panic!("{id}: declared {want}, got {got:?}"),
            }
            *tally.entry(match declared {
                "valid" => "valid",
                "invalid" => "invalid",
                "waiting" => "waiting",
                _ => "nothing",
            })
            .or_default() += 1;
        }
        valid.insert(id.to_owned(), here);
    }
    eprintln!("genesis_join_v2: {} cases, verdicts {tally:?}", cases.len());
    assert_eq!(tally.values().sum::<usize>(), 47);
}
