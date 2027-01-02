//! The keys to the services the owner uses, sealed.
//!
//! Each is kept with the one place it is for (scheme, host and port) and opened
//! for a request that goes there and for no other, so a changed address does not
//! carry a key to somebody else. It is opened at the send. Nothing reads a value
//! back out: what is listed is the place.
//!
//! The file lies in the data folder, so "Start over" and "Erase everything"
//! remove it with the rest.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use ciris_persist::encrypted_kv::{EncryptedKVStore as _, XChaChaKvStore};
use ciris_persist::prelude::Engine;
use ciris_units::Zeroizing;
use reqwest::Url;

const NS: &str = "unit_secrets";

/// The node's secrets for its adapters.
pub(super) struct Secrets {
    engine: Arc<Engine>,
    at: PathBuf,
    /// Opened when first asked for. A node whose owner uses no adapter never
    /// opens it.
    kv: tokio::sync::OnceCell<XChaChaKvStore>,
}

/// Why a secret is not opened.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum NotOpened {
    /// There is none of that name.
    Missing,
    /// It is for another place.
    ForAnotherPlace,
    /// The sealed store did not answer, or not with a secret.
    Unreadable(String),
}

/// Where a secret may go: scheme, host and port.
pub(super) fn place(address: &Url) -> String {
    address.origin().ascii_serialization()
}

impl Secrets {
    /// The secrets of the node whose data lies in `data_dir`.
    pub(super) fn of(engine: Arc<Engine>, data_dir: &Path) -> Self {
        Self { engine, at: data_dir.join("unit_secrets.kv"), kv: tokio::sync::OnceCell::new() }
    }

    async fn kv(&self) -> Result<&XChaChaKvStore, String> {
        let open = || async { self.engine.open_mls_state(self.at.clone()).await.map(|(kv, _custody)| kv) };
        self.kv.get_or_try_init(open).await.map_err(|e| format!("the sealed store: {e}"))
    }

    /// Keep `value` under `name`, for the place of `address` alone.
    ///
    /// # Errors
    /// The store's.
    pub(super) async fn keep(&self, name: &str, address: &Url, value: &str) -> Result<(), String> {
        let kept = Zeroizing::new(format!("{}\n{value}", place(address)));
        self.kv().await?.put(NS, name.as_bytes(), kept.as_bytes()).await.map_err(|e| e.to_string())
    }

    /// Forget `name`.
    ///
    /// # Errors
    /// The store's.
    pub(super) async fn forget(&self, name: &str) -> Result<(), String> {
        self.kv().await?.delete(NS, name.as_bytes()).await.map_err(|e| e.to_string())
    }

    /// Open `name` for a request to `address`.
    ///
    /// # Errors
    /// [`NotOpened`].
    pub(super) async fn open_for(&self, name: &str, address: &Url) -> Result<Zeroizing<String>, NotOpened> {
        match self.read(name).await? {
            None => Err(NotOpened::Missing),
            Some((at, value)) if at == place(address) => Ok(value),
            Some(_) => Err(NotOpened::ForAnotherPlace),
        }
    }

    /// The place `name` is for, where there is such a secret.
    ///
    /// # Errors
    /// [`NotOpened::Unreadable`].
    pub(super) async fn place_of(&self, name: &str) -> Result<Option<String>, NotOpened> {
        Ok(self.read(name).await?.map(|(at, _)| at))
    }

    async fn read(&self, name: &str) -> Result<Option<(String, Zeroizing<String>)>, NotOpened> {
        let kv = self.kv().await.map_err(NotOpened::Unreadable)?;
        let Some(bytes) = kv.get(NS, name.as_bytes()).await.map_err(|e| NotOpened::Unreadable(e.to_string()))? else {
            return Ok(None);
        };
        let bytes = Zeroizing::new(bytes);
        let read = std::str::from_utf8(&bytes).ok().and_then(|t| t.split_once('\n'));
        match read {
            Some((at, value)) => Ok(Some((at.to_owned(), Zeroizing::new(value.to_owned())))),
            None => Err(NotOpened::Unreadable(format!("the secret {name} does not read"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_secret_goes_to_its_own_place_and_to_no_other() {
        let signer = Arc::new(ciris_persist::prelude::LocalSigner::from_parts(
            ed25519_dalek::SigningKey::from_bytes(&[0x51; 32]),
            "unit-secrets-test".to_owned(),
            None,
            None,
        ));
        let engine = Arc::new(Engine::with_signer(signer, "sqlite::memory:").await.expect("engine"));
        let dir = std::env::temp_dir().join(format!("unit-secrets-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let u = |a: &str| Url::parse(a).expect("address");
        {
            let s = Secrets::of(Arc::clone(&engine), &dir);
            s.keep("model.main", &u("https://api.example.com/v1"), "sk-do-not-show").await.expect("kept");
            let opened = s.open_for("model.main", &u("https://api.example.com/v1/chat")).await.expect("opened");
            assert_eq!(opened.as_str(), "sk-do-not-show");
            for other in ["https://api.example.org/v1", "http://api.example.com/v1", "https://api.example.com:8443/v1", "https://api.example.com.evil.org/"] {
                assert_eq!(s.open_for("model.main", &u(other)).await, Err(NotOpened::ForAnotherPlace), "{other}");
            }
            assert_eq!(s.open_for("model.other", &u("https://api.example.com/")).await, Err(NotOpened::Missing));
        }
        let on_disk = std::fs::read(dir.join("unit_secrets.kv")).expect("the file");
        assert!(!on_disk.windows(8).any(|w| w == b"sk-do-no"), "the value is not on the disk in clear");
        let s = Secrets::of(engine, &dir);
        assert_eq!(s.place_of("model.main").await, Ok(Some("https://api.example.com".to_owned())), "opened again");
        s.forget("model.main").await.expect("forgotten");
        assert_eq!(s.place_of("model.main").await, Ok(None));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
