//! **What this node keeps for itself**: small things that are no statement of
//! anybody's, that no other node is given, and that outlive a restart.
//!
//! They lie in the store with everything else, sealed under the home's key root
//! like the keys of the rooms, each under its own word (the owner, 2027-01-01:
//! "Everything goes into persist's store"). So whoever copies, moves or erases the
//! store has them with it. Beside the store stays only what is needed before it
//! opens, or has to outlive it: the home's keys, the choices of the first start,
//! the lock, the log, and the note of a "Start over" that is not finished.

pub mod kept;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use ciris_edge::store_port::persist::{PersistStore, SealedKv};
use serde::{de::DeserializeOwned, Serialize};
use tokio::sync::OnceCell;

use crate::gone::persist::prelude::Engine;

/// The name the facts have in the store.
const NAME: &str = "server-own-facts.db";

/// This node's own facts. Opened at the first use.
pub struct OwnFacts {
    engine: Arc<Engine>,
    at: PathBuf,
    kv: OnceCell<SealedKv>,
}

impl OwnFacts {
    #[must_use]
    pub fn of(engine: Arc<Engine>, data_dir: &Path) -> Arc<Self> {
        Arc::new(Self { engine, at: data_dir.join(NAME), kv: OnceCell::new() })
    }

    async fn kv(&self) -> Result<&SealedKv, String> {
        self.kv
            .get_or_try_init(|| async {
                SealedKv::open(&PersistStore::new(Arc::clone(&self.engine)), &self.at).await.map_err(|e| format!("this node's own facts do not open: {e}"))
            })
            .await
    }

    /// The fact `key` of the kind `what`.
    ///
    /// # Errors
    /// The store's; a fact that does not read.
    pub async fn get<T: DeserializeOwned>(&self, what: &str, key: &str) -> Result<Option<T>, String> {
        let held = self.kv().await?.get(format!("{what}/{key}").as_bytes()).await.map_err(|e| e.to_string())?;
        held.map(|v| serde_json::from_slice(&v).map_err(|e| format!("{what}: {e}"))).transpose()
    }

    /// # Errors
    /// The store's.
    pub async fn put<T: Serialize>(&self, what: &str, key: &str, fact: &T) -> Result<(), String> {
        let v = serde_json::to_vec(fact).map_err(|e| format!("{what}: {e}"))?;
        self.kv().await?.put(format!("{what}/{key}").as_bytes(), &v).await.map_err(|e| e.to_string())
    }

    /// # Errors
    /// The store's.
    pub async fn delete(&self, what: &str, key: &str) -> Result<(), String> {
        self.kv().await?.delete(format!("{what}/{key}").as_bytes()).await.map_err(|e| e.to_string())
    }

    /// Every fact of the kind `what`, by its key. One that does not read is left
    /// out and said.
    ///
    /// # Errors
    /// The store's.
    pub async fn all<T: DeserializeOwned>(&self, what: &str) -> Result<Vec<(String, T)>, String> {
        let from = format!("{what}/");
        let held = self.kv().await?.list(from.as_bytes()).await.map_err(|e| e.to_string())?;
        let mut out = Vec::with_capacity(held.len());
        for (k, v) in held {
            let Some(key) = std::str::from_utf8(&k).ok().and_then(|k| k.strip_prefix(&from)) else { continue };
            match serde_json::from_slice(&v) {
                Ok(t) => out.push((key.to_owned(), t)),
                Err(e) => tracing::warn!(what, error = %e, "own facts: one does not read and is left out"),
            }
        }
        Ok(out)
    }
}
