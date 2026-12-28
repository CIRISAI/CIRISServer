//! The registry's old read paths, answered from edition-2 rows (0.7.0).
//!
//! Server 0.7.0 nodes take over the registry hostnames (Eric 2026-12-14).
//! Field CIRISVerify (20.x to 24) still asks the old paths, so a node answers
//! them in the old JSON shapes (Verify `registry.rs` / `function_integrity.rs`
//! at v23.16.1), read from the edition-2 rows the current releases register:
//! `ciris-binary-manifest/1` build rows and `ciris-file-manifest/1` trees.
//! Fresh start: no old registry row is imported (Eric 2026-12-14), so a
//! version that was never registered on the new mesh answers 404.
//!
//! | path | answer |
//! |---|---|
//! | `GET /v1/builds/{version}?project=` | `BuildRecord` from the standing file tree |
//! | `GET /v1/builds/hash/{hash}` | the same, found by the tree blob's digest |
//! | `GET /v1/verify/binary-manifest/{version}?project=` | `{version, binaries{target: "sha256:<hex>"}, generated_at}` |
//! | `GET /v1/verify/function-manifest/{version}/{target}?project=` | `FunctionManifest` |
//! | `GET /v1/verify/function-manifests/{version}?project=` | `{version, targets}` |
//! | `GET /v1/verify/key/{fingerprint}` | `KeyVerificationResponse` (200 `found: false` when not held) |
//! | `GET /v1/revocation/{id}` | `{license_id, revoked: false, …}`: none held on this mesh |
//!
//! Only rows that STAND are answered (Verify's verdict, read by persist), and
//! only when this node holds the blob. A missing build is 404, never an empty
//! 200: Verify reads a 200 that does not decode as a schema fault.
//! `binary_hash` is Verify's `canonical_binary_hash`, which its runtime
//! self-hash computes with the same function, so the old `"sha256:"` form
//! carries it as is.
use std::collections::BTreeMap;
use std::sync::Arc;

use axum::extract::{Path, Query};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use ciris_persist::Engine;
use ciris_verify_core::edition2::build_manifest::{self, BinaryManifest};
use ciris_verify_core::edition2::file_manifest::{self, FileManifest};
use serde::Deserialize;
use serde_json::json;

/// `?project=` on the old paths. Verify always sends it (v1.11.0+); an older
/// client that leaves it out meant `ciris-agent` (the registry's default).
#[derive(Deserialize, Default)]
pub(crate) struct ProjectQuery {
    project: Option<String>,
}

impl ProjectQuery {
    fn project(&self) -> &str {
        self.project.as_deref().filter(|p| !p.is_empty()).unwrap_or("ciris-agent")
    }
}

fn not_found(what: impl std::fmt::Display) -> Response {
    (StatusCode::NOT_FOUND, Json(json!({ "error": "not_found", "detail": what.to_string() }))).into_response()
}

fn unavailable(what: impl std::fmt::Display) -> Response {
    (StatusCode::SERVICE_UNAVAILABLE, Json(json!({ "error": "unavailable", "detail": what.to_string() }))).into_response()
}

fn iso_of_ms(ms: Option<u64>) -> String {
    ms.and_then(|m| i64::try_from(m).ok())
        .and_then(chrono::DateTime::<chrono::Utc>::from_timestamp_millis)
        .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        .unwrap_or_default()
}

/// The standing build rows for `(project, version)`, each with its decoded
/// blob, newest first; one per target (the newest standing row wins).
async fn standing_builds(
    engine: &Engine,
    project: &str,
    version: &str,
    target: Option<&str>,
) -> Result<Vec<(BinaryManifest, ciris_verify_core::edition2::build_standing::BuildStanding)>, Response> {
    let list = engine
        .builds_of(project, version, target)
        .await
        .map_err(|e| unavailable(format!("read the build rows: {e:?}")))?;
    let mut by_target: BTreeMap<String, (BinaryManifest, ciris_verify_core::edition2::build_standing::BuildStanding)> =
        BTreeMap::new();
    for e in list {
        if !e.standing.stands || !e.blob_held {
            continue;
        }
        let Some(h) = e.standing.manifest_hash else { continue };
        let Ok(Some(bytes)) = engine.file_bytes(&h).await else { continue };
        let Ok(m) = build_manifest::decode(&bytes) else { continue };
        let newer = by_target
            .get(&m.target)
            .is_none_or(|(_, s)| s.manifest_asserted_at_ms < e.standing.manifest_asserted_at_ms);
        if newer {
            by_target.insert(m.target.clone(), (m, e.standing));
        }
    }
    Ok(by_target.into_values().collect())
}

/// `GET /v1/verify/binary-manifest/{version}?project=`
pub(crate) async fn binary_manifest(
    engine: Arc<Engine>,
    Path(version): Path<String>,
    Query(q): Query<ProjectQuery>,
) -> Response {
    let builds = match standing_builds(&engine, q.project(), &version, None).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    if builds.is_empty() {
        return not_found(format!("no standing build of {} {version} on this mesh", q.project()));
    }
    let generated_at = iso_of_ms(builds.iter().filter_map(|(_, s)| s.manifest_asserted_at_ms).max());
    let binaries: BTreeMap<String, String> = builds
        .iter()
        .map(|(m, _)| (m.target.clone(), format!("sha256:{}", hex::encode(m.binary_hash))))
        .collect();
    Json(json!({ "version": version, "binaries": binaries, "generated_at": generated_at })).into_response()
}

/// `GET /v1/verify/function-manifest/{version}/{target}?project=`
pub(crate) async fn function_manifest(
    engine: Arc<Engine>,
    Path((version, target)): Path<(String, String)>,
    Query(q): Query<ProjectQuery>,
) -> Response {
    let builds = match standing_builds(&engine, q.project(), &version, Some(&target)).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let Some((m, s)) = builds.into_iter().find(|(m, _)| m.target == target) else {
        return not_found(format!("no standing build of {} {version} for {target}", q.project()));
    };
    let Some(functions) = m.functions.as_ref() else {
        // A row whose blob carries only the root: there is no table to serve.
        return not_found(format!("the build of {} {version} for {target} carries no function table", q.project()));
    };
    let table: BTreeMap<String, serde_json::Value> = functions
        .iter()
        .map(|f| {
            (
                f.name.clone(),
                json!({ "name": f.name, "offset": f.offset, "size": f.size, "hash": hex::encode(f.hash) }),
            )
        })
        .collect();
    let manifest_hash = s.manifest_hash.map(hex::encode).unwrap_or_default();
    Json(json!({
        "version": version,
        "target": target,
        "binary_hash": format!("sha256:{}", hex::encode(m.binary_hash)),
        "binary_version": m.version,
        "generated_at": iso_of_ms(s.manifest_asserted_at_ms),
        "functions": table,
        "manifest_hash": manifest_hash,
        // The registry signed this table; on the new mesh the build row is
        // the signed object (pipeline key, voiced and granted). Named here so
        // the old shape parses; its informational check against the old
        // registry key fails, which changes no level.
        "signature": {
            "classical": "",
            "classical_algorithm": "edition2-build-row",
            "pqc": "",
            "pqc_algorithm": "edition2-build-row",
            "key_id": s.manifest_pipeline.clone().unwrap_or_default(),
        },
        "metadata": {},
    }))
    .into_response()
}

/// `GET /v1/verify/function-manifests/{version}?project=`
pub(crate) async fn function_manifest_targets(
    engine: Arc<Engine>,
    Path(version): Path<String>,
    Query(q): Query<ProjectQuery>,
) -> Response {
    let builds = match standing_builds(&engine, q.project(), &version, None).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    if builds.is_empty() {
        return not_found(format!("no standing build of {} {version} on this mesh", q.project()));
    }
    let targets: Vec<String> = builds.into_iter().filter(|(m, _)| m.functions.is_some()).map(|(m, _)| m.target).collect();
    Json(json!({ "version": version, "targets": targets })).into_response()
}

fn build_record(tree: &FileManifest, row_hex: &str, manifest_hash: &[u8; 32], asserted_ms: Option<u64>) -> serde_json::Value {
    let files: BTreeMap<&str, String> = tree.files.iter().map(|f| (f.path.as_str(), hex::encode(f.sha256))).collect();
    let h = hex::encode(manifest_hash);
    json!({
        "build_id": row_hex,
        "version": tree.version,
        "build_hash": h,
        "file_manifest_hash": h,
        "file_manifest_count": tree.files.len(),
        "file_manifest_json": { "version": tree.version, "files": files },
        "includes_modules": [],
        "source_repo": null,
        "source_commit": null,
        "registered_at": asserted_ms.map_or(0, |m| m / 1000),
        "status": "active",
    })
}

/// The standing tree rows for `(project, version)` with their blobs, newest
/// first.
async fn standing_trees(engine: &Engine, project: &str, version: &str) -> Result<Vec<(FileManifest, String, [u8; 32], Option<u64>)>, Response> {
    let list = engine
        .file_trees_of(project, version, None)
        .await
        .map_err(|e| unavailable(format!("read the file-tree rows: {e:?}")))?;
    let mut out = Vec::new();
    for e in list {
        if !e.standing.stands || !e.blob_held {
            continue;
        }
        let Some(h) = e.standing.manifest_hash else { continue };
        let Ok(Some(bytes)) = engine.file_bytes(&h).await else { continue };
        let Ok(t) = file_manifest::decode(&bytes) else { continue };
        out.push((t, crate::rooms::hex_of(&e.row), h, e.standing.manifest_asserted_at_ms));
    }
    out.sort_by(|a, b| b.3.cmp(&a.3));
    Ok(out)
}

/// `GET /v1/builds/{version}?project=`: the newest standing tree. One
/// project's trees may be registered per target; the old path names none,
/// so the newest standing one answers.
pub(crate) async fn build_by_version(
    engine: Arc<Engine>,
    Path(version): Path<String>,
    Query(q): Query<ProjectQuery>,
) -> Response {
    let trees = match standing_trees(&engine, q.project(), &version).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    match trees.first() {
        Some((t, row, h, at)) => Json(build_record(t, row, h, *at)).into_response(),
        None => not_found(format!("no standing build of {} {version} on this mesh", q.project())),
    }
}

/// `GET /v1/builds/hash/{hash}`: the tree whose blob has that digest, if it
/// stands here.
pub(crate) async fn build_by_hash(engine: Arc<Engine>, Path(hash): Path<String>) -> Response {
    let Ok(raw) = hex::decode(hash.trim().trim_start_matches("sha256:")) else {
        return not_found("not a hex digest");
    };
    let Ok(digest) = <[u8; 32]>::try_from(raw.as_slice()) else {
        return not_found("not a 32-byte digest");
    };
    let Ok(Some(bytes)) = engine.file_bytes(&digest).await else {
        return not_found("no tree blob of that digest on this node");
    };
    let Ok(tree) = file_manifest::decode(&bytes) else {
        return not_found("that digest is not a file tree");
    };
    let trees = match standing_trees(&engine, &tree.project, &tree.version).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    match trees.iter().find(|(_, _, h, _)| *h == digest) {
        Some((t, row, h, at)) => Json(build_record(t, row, h, *at)).into_response(),
        None => not_found("no standing tree row names that digest"),
    }
}

/// The identity types a key record can carry here; `/v1/verify/key` looks in each.
const KEY_IDENTITY_TYPES: [&str; 4] = ["node", "user", "agent", "steward"];

/// How long the fingerprint index is kept before it is rebuilt.
const KEY_INDEX_TTL: std::time::Duration = std::time::Duration::from_secs(300);

/// One entry of the fingerprint index: what `/v1/verify/key` answers.
#[derive(Clone)]
struct IndexedKey {
    key_id: String,
    ed25519_b64: String,
    mldsa_b64: Option<String>,
    valid_from: i64,
    valid_until: Option<i64>,
}

type KeyIndex = (std::time::Instant, Arc<BTreeMap<String, IndexedKey>>);

static KEY_INDEX: std::sync::Mutex<Option<KeyIndex>> = std::sync::Mutex::new(None);

/// The index from lowercase hex SHA-256 of the raw Ed25519 public key (Verify's
/// `compute_ed25519_fingerprint`) to the stored key record, rebuilt at most
/// every [`KEY_INDEX_TTL`].
async fn key_index(engine: &Engine) -> Result<Arc<BTreeMap<String, IndexedKey>>, String> {
    if let Some((at, idx)) = KEY_INDEX.lock().map_err(|e| e.to_string())?.as_ref() {
        if at.elapsed() < KEY_INDEX_TTL {
            return Ok(Arc::clone(idx));
        }
    }
    use base64::Engine as _;
    use sha2::Digest as _;
    let dir = engine.federation_directory();
    let mut map = BTreeMap::new();
    for t in KEY_IDENTITY_TYPES {
        let rows = dir.list_keys_by_identity_type(t).await.map_err(|e| e.to_string())?;
        for r in rows {
            let Ok(pk) = base64::engine::general_purpose::STANDARD.decode(r.pubkey_ed25519_base64.trim()) else {
                continue;
            };
            let fp = hex::encode(sha2::Sha256::digest(&pk));
            map.entry(fp).or_insert(IndexedKey {
                key_id: r.key_id.clone(),
                ed25519_b64: r.pubkey_ed25519_base64.clone(),
                mldsa_b64: r.pubkey_ml_dsa_65_base64.clone(),
                valid_from: r.valid_from.timestamp(),
                valid_until: r.valid_until.map(|t| t.timestamp()),
            });
        }
    }
    let idx = Arc::new(map);
    *KEY_INDEX.lock().map_err(|e| e.to_string())? = Some((std::time::Instant::now(), Arc::clone(&idx)));
    Ok(idx)
}

/// `GET /v1/verify/key/{fingerprint}`: Verify's `KeyVerificationResponse`
/// for a key record this node holds, found by the lowercase hex SHA-256 of
/// its raw Ed25519 public key. Not held: 200 `found: false`, `NOT_FOUND`
/// (status 0). A record past its `valid_until` reads `KEY_REVOKED` (3), so
/// Verify does not take it for signing. Fresh start: the old registry's keys
/// were never imported, so they read not found.
pub(crate) async fn verify_key(engine: Arc<Engine>, Path(fp): Path<String>) -> Response {
    let fp = fp.trim().to_ascii_lowercase();
    if fp.len() != 64 || !fp.bytes().all(|b| b.is_ascii_hexdigit()) {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "bad_fingerprint", "detail": "the fingerprint is the 64-character hex SHA-256 of the Ed25519 public key" }))).into_response();
    }
    let idx = match key_index(&engine).await {
        Ok(i) => i,
        Err(e) => return unavailable(format!("could not read the key records: {e}")),
    };
    Json(key_answer(&fp, idx.get(&fp), chrono::Utc::now().timestamp())).into_response()
}

fn key_answer(fp: &str, k: Option<&IndexedKey>, now: i64) -> serde_json::Value {
    match k {
        None => json!({
            "found": false, "key_id": null, "org_id": null,
            "status": "NOT_FOUND", "status_code": 0,
            "ed25519_fingerprint": fp,
        }),
        Some(k) => {
            let lapsed = k.valid_until.is_some_and(|u| u <= now);
            let mldsa_fp = k.mldsa_b64.as_deref().and_then(|b| {
                use base64::Engine as _;
                use sha2::Digest as _;
                base64::engine::general_purpose::STANDARD.decode(b.trim()).ok().map(|pk| hex::encode(sha2::Sha256::digest(pk)))
            });
            json!({
                "found": true,
                "key_id": k.key_id,
                "org_id": null,
                "status": if lapsed { "KEY_REVOKED" } else { "KEY_ACTIVE" },
                "status_code": if lapsed { 3 } else { 1 },
                "ed25519_fingerprint": fp,
                "ml_dsa_65_fingerprint": mldsa_fp,
                "ed25519_public_key": k.ed25519_b64,
                "ml_dsa_65_public_key": k.mldsa_b64,
                "activated_at": k.valid_from,
                "revoked_at": if lapsed { k.valid_until } else { None },
                "revocation_reason": if lapsed { Some("expired") } else { None },
            })
        }
    }
}

/// `GET /v1/revocation/{id}`: Verify before 21 asks it for its deployment.
/// The new mesh holds no entity revocations (no signer rule for them yet), so
/// the answer is "not revoked", and never an error or a 404: old Verify
/// fails closed on either.
pub(crate) async fn revocation(Path(id): Path<String>) -> Response {
    Json(json!({
        "license_id": id,
        "revoked": false,
        "revoked_at": null,
        "reason": null,
        "checked_at": chrono::Utc::now().timestamp(),
    }))
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_record_has_the_fields_verify_parses() {
        let tree = FileManifest {
            project: "ciris-agent".into(),
            version: "3.0.10".into(),
            target: "any".into(),
            tool: "t/1".into(),
            files: vec![file_manifest::FileEntry { path: "a.py".into(), size: 1, sha256: [7; 32] }],
        };
        let v = build_record(&tree, "ab", &[1; 32], Some(1_700_000_000_000));
        for k in ["build_id", "version", "build_hash", "file_manifest_hash", "file_manifest_count", "file_manifest_json"] {
            assert!(v.get(k).is_some(), "{k}");
        }
        assert_eq!(v["file_manifest_json"]["files"]["a.py"], hex::encode([7u8; 32]));
        assert_eq!(v["registered_at"], 1_700_000_000);
    }

    #[test]
    fn a_key_answer_reads_as_verify_parses_it() {
        let fp = "ab".repeat(32);
        let none = key_answer(&fp, None, 100);
        assert_eq!(none["found"], false);
        assert_eq!(none["status"], "NOT_FOUND");
        let k = IndexedKey { key_id: "k".into(), ed25519_b64: "AAAA".into(), mldsa_b64: None, valid_from: 1, valid_until: Some(200) };
        let live = key_answer(&fp, Some(&k), 100);
        assert_eq!((live["found"].as_bool(), live["status_code"].as_i64()), (Some(true), Some(1)));
        let lapsed = key_answer(&fp, Some(&k), 300);
        assert_eq!((lapsed["status"].as_str(), lapsed["status_code"].as_i64()), (Some("KEY_REVOKED"), Some(3)));
    }

    #[test]
    fn a_missing_project_reads_as_the_agent() {
        assert_eq!(ProjectQuery::default().project(), "ciris-agent");
    }
}
