//! 0.6 rev 12: a TEST-ONLY in-process claim for an agent probe home.
//!
//! Compiled only with the `test-anchor` feature; the release wheel (the
//! `[tool.maturin]` features) never carries it, and
//! `tests/python_module_smoke.py` asserts `_test_claim` is absent there.
//!
//! It does what a first run does over HTTP, in process, on the Engine the
//! agent opened: the node's own `key:record`, the owner's software key minted
//! in `<home>/user_seeds` from a given Ed25519 seed (so a probe is repeatable),
//! the owner binding signed by that key and posted to `POST /v1/setup/root`
//! (the same router compose mounts), a Root WA session for the owner, and the
//! owner seed location registered for this process
//! (`node_key::set_user_seed_dir`). With it an agent probe runs request ->
//! approved response (`bearer` = the returned session) -> amendment ->
//! `deferrals_of` end to end.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use anyhow::{anyhow, Context, Result};
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use base64::Engine as _;
use ciris_persist::prelude::Engine;
use tower::ServiceExt as _;

/// The owner key's alias in the probe home's seed directory.
pub const PROBE_OWNER_ALIAS: &str = "probe-owner";
const PROBE_PIN: &str = "424242";

/// What the probe claim answers.
#[derive(Debug, Clone)]
pub struct ProbeClaim {
    /// This node's derived key id (the binding's `sub`).
    pub node: String,
    /// The owner's identity reference.
    pub owner: String,
    /// A live owner session (Root WA), for `emit_deferral_response(bearer=...)`.
    pub bearer: String,
    /// Where the owner's seed lives.
    pub seed_dir: std::path::PathBuf,
}

async fn post(router: &axum::Router, path: &str, body: serde_json::Value) -> Result<(StatusCode, serde_json::Value)> {
    let mut req = Request::post(path)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))?;
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    let resp = router.clone().oneshot(req).await.map_err(|e| anyhow!("{path}: {e}"))?;
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await?;
    let json = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| serde_json::Value::String(String::from_utf8_lossy(&bytes).into()));
    Ok((status, json))
}

/// Claim the node behind `engine` for an owner whose Ed25519 seed is
/// `owner_seed`, in `home`. A home already holding the seed file reuses it.
///
/// # Errors
/// Any step that fails, by name.
pub async fn claim_probe_home(engine: &Arc<Engine>, home: &Path, owner_seed: [u8; 32]) -> Result<ProbeClaim> {
    use ciris_persist::wa_cert::{TokenType, WaCert, WaRole};
    std::fs::create_dir_all(home).with_context(|| format!("create {}", home.display()))?;
    let seed_dir = home.join("user_seeds");
    std::fs::create_dir_all(&seed_dir).with_context(|| format!("create {}", seed_dir.display()))?;
    let seed_file = seed_dir.join(format!("{PROBE_OWNER_ALIAS}.ed25519.seed"));
    if !seed_file.exists() {
        std::fs::write(&seed_file, owner_seed).with_context(|| format!("write {}", seed_file.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&seed_file, std::fs::Permissions::from_mode(0o600));
        }
    }

    // The node's own key:record (the boot step).
    let node = engine.local_derived_key_id().await.map_err(|e| anyhow!("node id: {e}"))?;
    let mut cfg = crate::ServerConfig::defaults().map_err(|e| anyhow!("config: {e}"))?;
    cfg.key_id = node.clone();
    crate::register_self_key(engine, &cfg).await.map_err(|e| anyhow!("register_self_key: {e}"))?;
    let node_key = ciris_persist::federation::edition2::produce::composite_public_key(
        engine.composite_signer("test_claim").map_err(|e| anyhow!("node signer: {e}"))?,
    )
    .await
    .map_err(|e| anyhow!("node composite key: {e}"))?;
    let node_ed_b64 = base64::engine::general_purpose::STANDARD.encode(node_key.ed25519_half());

    let router = crate::identity::router(Arc::clone(engine), "probe-node".into(), seed_dir.clone()).merge(
        crate::auth::bootstrap::router(
            Arc::clone(engine),
            Default::default(),
            node.clone(),
            node_ed_b64.clone(),
            Some(PROBE_PIN.into()),
            None,
        ),
    );

    // The owner's key (software custody; the Ed25519 half from the given seed).
    let (st, minted) = post(
        &router,
        "/v1/self/identity",
        serde_json::json!({ "backend": "software", "key_id": PROBE_OWNER_ALIAS }),
    )
    .await?;
    if st != StatusCode::OK {
        return Err(anyhow!("mint the owner: {st} {minted}"));
    }
    let owner = minted["key_id"].as_str().ok_or_else(|| anyhow!("mint answered no key_id: {minted}"))?.to_owned();
    let person_signer = crate::identity::hardware_user_local_signer(
        crate::identity::UserIdentityBackend::Software,
        PROBE_OWNER_ALIAS,
        seed_dir.clone(),
    )
    .await
    .map_err(|e| anyhow!("re-open the owner's key: {e}"))?;
    let scopes: Vec<String> = crate::auth::ownership::OWNER_BINDING_INFRA_SCOPES
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    let binding = crate::auth::ownership::build_signed_owner_binding(engine, &person_signer, &node, &scopes, "self")
        .await
        .map_err(|e| anyhow!("owner binding: {e}"))?;
    let (st, claimed) = post(
        &router,
        "/v1/setup/root",
        serde_json::json!({
            "key_id": node,
            "pubkey_ed25519_base64": node_ed_b64,
            "cohort_scope": "self",
            "claim_pin": PROBE_PIN,
            "owner_binding": binding,
        }),
    )
    .await?;
    if st != StatusCode::CREATED {
        return Err(anyhow!("POST /v1/setup/root answered {st}: {claimed}"));
    }

    // The owner's session: a Root WA.
    let wa = format!("wa-probe-{}", &owner[owner.len().saturating_sub(8)..]);
    let now = chrono::Utc::now();
    let cert = WaCert {
        wa_id: wa.clone(),
        name: wa.clone(),
        role: WaRole::Root,
        pubkey: base64::engine::general_purpose::STANDARD.encode([0u8; 32]),
        jwt_kid: format!("kid-{wa}"),
        password_hash: None,
        api_key_hash: None,
        oauth_provider: None,
        oauth_external_id: None,
        oauth_links: None,
        veilid_id: None,
        auto_minted: false,
        parent_wa_id: None,
        parent_signature: None,
        scopes: serde_json::json!([]),
        custom_permissions: None,
        adapter_id: None,
        adapter_name: None,
        adapter_metadata: None,
        token_type: TokenType::Session,
        created: now,
        last_login: None,
        active: true,
    };
    crate::auth::store::upsert(engine, cert).await.map_err(|e| anyhow!("wa cert: {e}"))?;
    let bearer = crate::auth::session::test_support_issue_session_token(&wa);
    crate::node_key::set_user_seed_dir(seed_dir.clone(), PROBE_OWNER_ALIAS.to_owned());
    Ok(ProbeClaim {
        node,
        owner,
        bearer,
        seed_dir,
    })
}
