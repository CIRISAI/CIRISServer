//! **Attested App Attest keys**, this node's own and never replicated
//! ([`crate::own_facts`]).

use std::collections::HashMap;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use crate::own_facts::OwnFacts;

const WHAT: &str = "app_attest_key";

/// The file of 0.7.13 and before. It is not read: a key that is not known here is
/// answered as such, and the app attests anew.
pub const KEY_STORE_FILE_BEFORE: &str = "app_attest_keys.sqlite";

/// An attested App Attest public key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredAttestationKey {
    pub key_id: String,
    /// SEC1 uncompressed P-256 point (65 bytes).
    #[serde(with = "hex::serde")]
    pub public_key: Vec<u8>,
    pub counter: u32,
    #[serde(with = "hex::serde")]
    pub app_id_hash: Vec<u8>,
    pub environment: String,
    pub created_at: u64,
}

/// The node's attested keys.
#[derive(Default)]
pub struct KeyStore {
    /// `None`: they live only as long as the process.
    facts: Option<Arc<OwnFacts>>,
    /// Those that are in no store, or could not be written there: a counter that
    /// rose is not to be used again as long as the process lives.
    held: Mutex<HashMap<String, StoredAttestationKey>>,
}

impl KeyStore {
    #[must_use]
    pub fn of(facts: Arc<OwnFacts>) -> Self {
        Self { facts: Some(facts), held: Mutex::default() }
    }

    /// One that lives only as long as the process.
    #[must_use]
    pub fn in_memory() -> Self {
        Self::default()
    }

    async fn read(&self, held: &HashMap<String, StoredAttestationKey>, key_id: &str) -> Result<Option<StoredAttestationKey>, String> {
        match (held.get(key_id), &self.facts) {
            (Some(k), _) => Ok(Some(k.clone())),
            (None, Some(f)) => f.get(WHAT, key_id).await,
            (None, None) => Ok(None),
        }
    }

    async fn write(&self, held: &mut HashMap<String, StoredAttestationKey>, k: StoredAttestationKey) -> Result<(), String> {
        let Some(f) = &self.facts else {
            held.insert(k.key_id.clone(), k);
            return Ok(());
        };
        match f.put(WHAT, &k.key_id, &k).await {
            Ok(()) => {
                held.remove(&k.key_id);
                Ok(())
            }
            Err(e) => {
                held.insert(k.key_id.clone(), k);
                Err(e)
            }
        }
    }

    /// Insert or replace a key.
    ///
    /// # Errors
    /// It is not in the store; the process knows it all the same.
    pub async fn put(&self, k: &StoredAttestationKey) -> Result<(), String> {
        self.write(&mut *self.held.lock().await, k.clone()).await
    }

    /// # Errors
    /// The store's.
    pub async fn get(&self, key_id: &str) -> Result<Option<StoredAttestationKey>, String> {
        self.read(&*self.held.lock().await, key_id).await
    }

    /// Raise the counter; never lowers it.
    ///
    /// # Errors
    /// As [`Self::get`] and [`Self::put`].
    pub async fn update_counter(&self, key_id: &str, counter: u32) -> Result<(), String> {
        let mut held = self.held.lock().await;
        match self.read(&held, key_id).await? {
            Some(k) if k.counter < counter => self.write(&mut held, StoredAttestationKey { counter, ..k }).await,
            _ => Ok(()),
        }
    }
}
