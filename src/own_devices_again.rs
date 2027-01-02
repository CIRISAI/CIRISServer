//! **Start over, and the same person takes the device back: it finds their other
//! devices again** (CIRISServer#1161).
//!
//! The store is empty after Start over, so the device knew nobody, and the person's
//! other devices know it as given up. Each waited for the other, for good.
//!
//! So Start over leaves one sealed note beside the keys: which other devices the
//! person has, as the signed rows that say so. It is sealed under a key that only the
//! person's own signature gives ([`key_from`]). When they claim the device again, it
//! opens the note, puts the rows, and is one of their devices that knows the others: it
//! tells them of the new claim as it tells them everything at the person's self.
//!
//! **Somebody else who takes the device over learns nothing from it**: they can't open
//! it, and it is removed as soon as the device has an owner who can't. Erase everything
//! removes it with the keys it lies beside.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use ciris_persist::federation::edition2::names::RowId;
use serde::{Deserialize, Serialize};

use crate::gone::persist::prelude::{Engine, LocalSigner};
use crate::owner_signer_capsule::{for_owned_node_in, CapsuleRefusal};

/// The note, in the folder of the device's keys: Start over keeps that folder, Erase
/// everything removes it.
const FILE: &str = "own_devices_again.sealed";
/// What the person signs to get the key. It is signed for nothing else, and the
/// signature is never kept or sent.
const LABEL: &str = "ciris own devices again, 1";
/// How often a device with such a note looks whether it has an owner.
const EVERY: std::time::Duration = std::time::Duration::from_secs(3);

#[derive(Serialize, Deserialize)]
struct Sealed {
    salt: String,
    text: String,
}

fn random<const N: usize>() -> Result<[u8; N], String> {
    let mut b = [0u8; N];
    ciris_crypto::random::fill(&mut b).map_err(|e| format!("rng: {e}"))?;
    Ok(b)
}

/// The key of the note: from the Ed25519 half of the person's signature over this
/// node and `salt`. That half is the same at every signing (RFC 8032), whether the key
/// is a file or sits in a chip; the other half need not be, and is left out.
async fn key_from(person: &LocalSigner, node: &str, salt: &str) -> Result<zeroize::Zeroizing<[u8; 32]>, String> {
    let said = zeroize::Zeroizing::new(person.sign_composite(format!("{LABEL}\n{node}\n{salt}").as_bytes()).await.map_err(|e| format!("sign: {e}"))?);
    let half = said.len().checked_sub(64).ok_or("a signature without its second half")?;
    let mut key = zeroize::Zeroizing::new([0u8; 32]);
    hkdf::Hkdf::<sha2::Sha256>::new(Some(salt.as_bytes()), &said[half..]).expand(LABEL.as_bytes(), key.as_mut()).map_err(|e| format!("hkdf: {e}"))?;
    Ok(key)
}

/// A key is used for one text, so the nonce is fixed.
fn cipher(key: &[u8; 32]) -> Result<(Aes256Gcm, Nonce<aes_gcm::aead::consts::U12>), String> {
    Ok((Aes256Gcm::new_from_slice(key).map_err(|e| e.to_string())?, Nonce::default()))
}

async fn seal(person: &LocalSigner, node: &str, rows: &[String]) -> Result<Sealed, String> {
    let salt = hex::encode(random::<32>()?);
    let key = key_from(person, node, &salt).await?;
    if *key != *key_from(person, node, &salt).await? {
        return Err("this key signs differently each time, so nothing could be opened again".to_owned());
    }
    let (c, n) = cipher(&key)?;
    let clear = serde_json::to_vec(rows).map_err(|e| e.to_string())?;
    Ok(Sealed { text: hex::encode(c.encrypt(&n, clear.as_slice()).map_err(|e| format!("seal: {e}"))?), salt })
}

/// `None`: another person's.
async fn open(person: &LocalSigner, node: &str, note: &Sealed) -> Result<Option<Vec<String>>, String> {
    let (c, n) = cipher(&*key_from(person, node, &note.salt).await?)?;
    let Some(clear) = hex::decode(&note.text).ok().and_then(|t| c.decrypt(&n, t.as_slice()).ok()) else { return Ok(None) };
    serde_json::from_slice(&clear).map(Some).map_err(|e| e.to_string())
}

/// The rows that tell which other devices `person` has: who owns them, and the
/// person's device list, each with what it stands on.
async fn rows_of_the_others(engine: &Engine, person: &str, this: &str) -> Result<Vec<String>, String> {
    let dir = engine.federation_directory();
    let others: Vec<String> =
        crate::auth::ownership::nodes_owned_by(dir.as_ref(), person).await.map_err(|e| format!("nodes_owned_by: {e}"))?.into_iter().filter(|n| n != this).collect();
    if others.is_empty() {
        return Ok(Vec::new());
    }
    let mut ids: BTreeSet<RowId> = BTreeSet::new();
    for n in &others {
        let said = crate::owner_binding_ends::stated_by(dir.as_ref(), person, n).await?;
        ids.extend(said.live.iter().filter(|(_, (_, r))| r.payload.get_text("for_key_id").is_none()).map(|(id, _)| *id));
    }
    let list = crate::own_devices::listed(engine, person).await?;
    let occurrence = ciris_verify_core::namespace_match::family_id(ciris_persist::federation::edition2::occurrence::OCCURRENCE_FAMILY);
    for k in list.live.iter().chain(&list.ended) {
        for st in dir.edition2_statements_about(&occurrence, k).await.map_err(|e| format!("the list's rows about {k}: {e}"))? {
            if let Ok(r) = ciris_persist::ask::rows::decode_statement(&st) {
                if r.payload.get_text("for_key_id").is_none() {
                    ids.insert(r.row_id);
                }
            }
        }
    }
    let signers = others.into_iter().chain([person.to_owned()]);
    crate::owner_binding_ends::past_of(dir.as_ref(), ids, signers).await
}

fn write(at: &Path, note: &Sealed) -> std::io::Result<()> {
    use std::io::Write as _;
    let tmp = at.with_extension("tmp");
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut f = o.open(&tmp)?;
    f.write_all(&serde_json::to_vec(note).map_err(std::io::Error::other)?)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, at)
}

/// Leave the note for the person whose key is here. Nothing waits on it: without it
/// the device is taken back as it was until 0.7.13.
pub(crate) async fn leave(engine: &Arc<Engine>, identity: &Path, seeds: PathBuf, node: &str) {
    let done = async {
        let person = match for_owned_node_in(engine, node, seeds).await {
            Ok(c) => c,
            // An added device has no key of the person's: they add it again by the code.
            Err(CapsuleRefusal::NoFedIdentity | CapsuleRefusal::NotTheOwner) => return Ok(0),
            Err(e) => return Err(format!("the person's key: {e}")),
        };
        let owner = crate::auth::ownership::node_owner(engine, node).await?.ok_or("this device has no owner")?;
        let rows = rows_of_the_others(engine, &owner, node).await?;
        if !rows.is_empty() {
            write(&identity.join(FILE), &seal(person.local_signer(), node, &rows).await?).map_err(|e| e.to_string())?;
        }
        Ok::<_, String>(rows.len())
    };
    match done.await {
        Ok(rows) => tracing::info!(rows, "start over: a sealed note of the person's other devices is kept for them"),
        Err(e) => tracing::warn!(error = %e, "start over: no note of the person's other devices is kept; they don't find this one by themselves"),
    }
}

/// What became of the note.
#[derive(Debug, PartialEq, Eq)]
enum Read {
    /// Nobody owns the device yet, or their key could not be opened now.
    Later,
    /// It is gone, and nothing was learned from it.
    NotTheirs,
    /// So many rows are in the store again.
    Put(usize),
}

async fn read(engine: &Arc<Engine>, at: &Path, seeds: PathBuf) -> Result<Read, String> {
    let note: Sealed = serde_json::from_slice(&std::fs::read(at).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    let node = crate::node_key::this_node_id(engine).await.map_err(|e| format!("this node's key: {e:#}"))?;
    if crate::auth::ownership::node_owner(engine, &node).await?.is_none() {
        return Ok(Read::Later);
    }
    let rows = match for_owned_node_in(engine, &node, seeds).await {
        Ok(c) => open(c.local_signer(), &node, &note).await?,
        Err(CapsuleRefusal::NoFedIdentity | CapsuleRefusal::NotTheOwner) => None,
        Err(e) => {
            tracing::debug!(error = %e, "start over: the owner's key does not open now");
            return Ok(Read::Later);
        }
    };
    let Some(rows) = rows else { return Ok(Read::NotTheirs) };
    crate::owner_binding_ends::put_past(engine, &rows).await;
    crate::mesh_runtime::wake_store().await;
    Ok(Read::Put(rows.len()))
}

/// Read the note once the device has an owner again, and remove it. Nothing runs where
/// there is none.
pub(crate) fn spawn(engine: Arc<Engine>, identity: PathBuf, seeds: PathBuf) {
    let at = identity.join(FILE);
    if !at.exists() {
        return;
    }
    crate::workload::spawn_loop("own_devices_again", async move {
        loop {
            tokio::select! {
                () = crate::node_control::stopping() => break,
                () = tokio::time::sleep(EVERY) => {}
            }
            match read(&engine, &at, seeds.clone()).await {
                Ok(Read::Later) => continue,
                Ok(r) => tracing::info!(read = ?r, "start over: the note of the earlier owner's devices is read and removed"),
                Err(e) => tracing::warn!(error = %e, "start over: the note of the earlier owner's devices does not read; it is removed"),
            }
            if let Err(e) = std::fs::remove_file(&at) {
                tracing::warn!(error = %e, "start over: the note could not be removed");
                continue;
            }
            break;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn person(seed: u8) -> LocalSigner {
        let pqc = ciris_keyring::MlDsa65SoftwareSigner::from_seed_bytes(&[seed ^ 0x55; 32], "a person-pqc".to_owned()).expect("seed");
        LocalSigner::from_parts(ed25519_dalek::SigningKey::from_bytes(&[seed; 32]), "a person".to_owned(), Some(Arc::new(pqc)), Some("a person-pqc".to_owned()))
    }

    /// Only the person who left it reads it, on the node they left it on.
    #[tokio::test]
    async fn only_the_same_person_opens_it() {
        let rows = vec!["aa".to_owned(), "bb".to_owned()];
        let note = seal(&person(1), "node-1", &rows).await.expect("seal");
        assert!(!serde_json::to_string(&note).unwrap().contains("aa\",\"bb"), "the rows are in clear");
        assert_eq!(open(&person(1), "node-1", &note).await.expect("open"), Some(rows));
        assert_eq!(open(&person(2), "node-1", &note).await.expect("open"), None, "somebody else read it");
        assert_eq!(open(&person(1), "node-2", &note).await.expect("open"), None, "on another node");
    }
}
