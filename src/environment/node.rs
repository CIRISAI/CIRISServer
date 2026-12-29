//! [`Host`] on the real node: the signed configuration, a folder of the data
//! directory, and the network.
//!
//! The bytes lie in `<data_dir>/environment/held/<sha256>` and not in the
//! store's blob plane: every door of that plane that a caller can reach signs
//! a holding claim, and a capture is held unsigned. "Start over" and "Erase
//! everything" clear the data directory, and this with it.

use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use chrono::{DateTime, Utc};

use super::capture::{Capture, Unsigned};
use super::host::{FetchError, Host, Request, Response};
use super::{http, sources, Environment};
use crate::gone::persist::prelude::Engine;

static CURRENT: RwLock<Option<Environment>> = RwLock::new(None);

/// The [`Environment`] of the node that runs in this process.
#[must_use]
pub fn current() -> Option<Environment> {
    CURRENT.read().unwrap_or_else(PoisonError::into_inner).clone()
}

/// Open the module for the node that starts, and make it [`current`].
pub fn open(engine: Arc<Engine>, data_dir: &Path) -> Environment {
    let http = http::client(true).map_err(|e| tracing::warn!(error = %e, "environment: no way out; nothing can be asked")).ok();
    let host = NodeHost { engine, dir: data_dir.join("environment"), http };
    let env = Environment::new(Arc::new(host), sources::all());
    *CURRENT.write().unwrap_or_else(PoisonError::into_inner) = Some(env.clone());
    env
}

struct NodeHost {
    engine: Arc<Engine>,
    dir: PathBuf,
    http: Option<reqwest::Client>,
}

/// Write beside and rename, so a crash leaves the old file or the new one.
fn write(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let beside = path.with_extension("new");
    std::fs::write(&beside, bytes)?;
    std::fs::rename(&beside, path)
}

async fn on_disk<T: Send + 'static>(f: impl FnOnce() -> std::io::Result<T> + Send + 'static) -> Result<T, String> {
    match tokio::task::spawn_blocking(f).await {
        Ok(r) => r.map_err(|e| e.to_string()),
        Err(e) => Err(e.to_string()),
    }
}

impl NodeHost {
    fn index(&self) -> PathBuf {
        self.dir.join("captures.json")
    }

    /// `None` for anything that is not a digest: it becomes a file's name.
    fn body(&self, digest: &str) -> Option<PathBuf> {
        let is_digest = digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit());
        is_digest.then(|| self.dir.join("held").join(digest))
    }
}

#[async_trait::async_trait]
impl Host for NodeHost {
    /// Persist v63.6.2 (and 63.9.0's branch) has no producer of
    /// `observation:result:http:v1`. When it has one: draft it from the
    /// capture's facts and this build's digest, sign it with the node's pen
    /// (`crate::graph_config::node_pen`), put it with
    /// `Engine::put_edition2_statement`, read it back, answer its id.
    async fn sign(&self, _capture: &Capture) -> Result<String, Unsigned> {
        Err(Unsigned::NoProducer)
    }

    async fn hold(&self, digest: &str, bytes: &[u8]) -> Result<(), String> {
        let path = self.body(digest).ok_or("not a digest")?;
        let bytes = bytes.to_vec();
        on_disk(move || write(&path, &bytes)).await
    }

    async fn held(&self, digest: &str) -> Option<Vec<u8>> {
        let path = self.body(digest)?;
        on_disk(move || std::fs::read(path)).await.ok()
    }

    async fn drop_held(&self, digest: &str) {
        if let Some(path) = self.body(digest) {
            let _ = on_disk(move || std::fs::remove_file(path)).await;
        }
    }

    async fn load_index(&self) -> Option<Vec<u8>> {
        let path = self.index();
        on_disk(move || std::fs::read(path)).await.ok()
    }

    async fn save_index(&self, bytes: &[u8]) -> Result<(), String> {
        let (path, bytes) = (self.index(), bytes.to_vec());
        on_disk(move || write(&path, &bytes)).await
    }

    async fn setting(&self, key: &str) -> Result<Option<serde_json::Value>, String> {
        let entry = crate::graph_config::get_config(&self.engine, key).await.map_err(|e| format!("{key}: {e}"))?;
        entry.map(|e| serde_json::to_value(e.value).map_err(|e| e.to_string())).transpose()
    }

    fn now(&self) -> DateTime<Utc> {
        Utc::now()
    }

    async fn sleep(&self, d: Duration) {
        tokio::time::sleep(d).await;
    }

    async fn fetch(&self, request: Request) -> Result<Response, FetchError> {
        let client = self.http.as_ref().ok_or(FetchError::Unreachable)?;
        http::fetch(client, request, Utc::now()).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::ConnectInfo;
    use serde_json::json;
    use tower::ServiceExt as _;

    /// The real host: files, the signed configuration, the unsigned seam and
    /// the gate. It asks nobody.
    #[tokio::test]
    async fn the_real_node_holds_reads_its_settings_and_keeps_strangers_out() {
        let pqc = ciris_keyring::MlDsa65SoftwareSigner::from_seed_bytes(&[0x6F; 32], "environment-test-pqc".to_string()).expect("a key");
        let signer = Arc::new(ciris_persist::prelude::LocalSigner::from_parts(
            ed25519_dalek::SigningKey::from_bytes(&[0x6E; 32]),
            "environment-test".to_string(),
            Some(Arc::new(pqc)),
            Some("environment-test-pqc".to_string()),
        ));
        let engine = Arc::new(Engine::with_signer(signer, "sqlite::memory:").await.expect("engine"));
        let node = engine.register_self_federation_key("node", None, None).await.expect("the node's key record");
        let dir = std::env::temp_dir().join(format!("environment-test-{}", uuid::Uuid::new_v4()));
        let host = NodeHost { engine: Arc::clone(&engine), dir: dir.join("environment"), http: None };

        let digest = super::super::capture::Descriptor::of(b"bytes").digest;
        assert_eq!((host.held(&digest).await, host.load_index().await), (None, None));
        host.hold(&digest, b"bytes").await.expect("held");
        assert_eq!(host.held(&digest).await.as_deref(), Some(&b"bytes"[..]));
        host.drop_held(&digest).await;
        assert_eq!(host.held(&digest).await, None);
        assert!(host.hold("../../elsewhere", b"x").await.is_err(), "only a digest names a file");
        host.save_index(b"{}").await.expect("saved");
        assert_eq!(host.load_index().await.as_deref(), Some(&b"{}"[..]));

        let key = "environment-test-setting";
        assert_eq!(host.setting(key).await, Ok(None));
        crate::graph_config::set_config(&engine, key, crate::graph_config::ConfigValue::Bool(false), &node, crate::graph_config::ConfigScope::Local)
            .await
            .expect("a signed setting");
        assert_eq!(host.setting(key).await, Ok(Some(json!(false))), "and it reads as plain JSON");

        let router = super::super::routes::router(Arc::clone(&engine), &dir);
        assert!(current().is_some(), "what the assistant asks is the same one");
        let ask = async |ip: [u8; 4]| {
            let mut r = axum::http::Request::get("/v1/environment/free-tools").body(axum::body::Body::empty()).expect("a request");
            r.extensions_mut().insert(ConnectInfo(std::net::SocketAddr::from((ip, 50_000))));
            router.clone().oneshot(r).await.expect("an answer")
        };
        assert_eq!(ask([192, 168, 1, 9]).await.status().as_u16(), 401, "the network is not the operator");
        let here = ask([127, 0, 0, 1]).await;
        assert_eq!(here.status().as_u16(), 200);
        let bytes = axum::body::to_bytes(here.into_body(), 1 << 20).await.expect("a body");
        let got: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
        assert_eq!(got["data"]["free_tools"][1], json!({ "id": "weather", "default_on": true, "asks": ["MET Norway"], "sends": "place_rough" }));

        let env = current().expect("open");
        let p = super::super::service::Params { area: Some("851f8347fffffff".into()), ..Default::default() };
        assert_eq!(env.read("weather", &p).await.expect("an answer")["state"], "not_held");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
