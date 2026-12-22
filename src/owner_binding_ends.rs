//! **A reset ends the owner's binding of this node** (CIRISServer#1092).
//!
//! The owner's ruling (2026-12-22): Reset takes the person back through
//! first-time setup on this device with the node key kept, so after a reset
//! the device stays UNCLAIMED until somebody claims it in that setup. Wipe
//! clears everything, the keys included.
//!
//! Until 0.7.7 a reset cleared the store and kept the node key, and the
//! owner's binding of that key is a signed row other nodes hold: within a
//! minute it came back over the mesh and the node read as owned again with
//! nobody claiming (the agent's runs: unclaimed at 19:42:07, owned again at
//! 19:43:03). Ignoring the binding here would not do: after a reset someone
//! else may claim the device, and the old owner's other devices would still
//! count it as theirs and could send it that person's own rows.
//!
//! So the reset, made with the owner's session, signs the END of every owner
//! binding of this node by that owner (persist's
//! `ask::produce::revoke_owner_binding`, a `key:revocation:v1` naming the
//! binding in `refs.head`, placed at `federation` so the mesh carries it; the
//! node key stays live and unowned, and a later claim makes a new binding
//! that stands). The signed rows are put in the store at once, and kept in
//! [`FILE`] in the home, which a reset does not remove and a wipe does. At the
//! next start they are put in the (cleared) store before anything reads who
//! owns the node, and again until they conclude; the file is dropped then.
//!
//! **No flash.** While the file is held, every binding it ends is left out of
//! this node's owner reading ([`is_ended`], read by
//! `ownership::node_owner_in`), so the node cannot read as owned between the
//! old binding's arrival and the end's conclusion at the door.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::{LazyLock, RwLock};

use serde::{Deserialize, Serialize};

use crate::gone::persist::prelude::{Engine, LocalSigner};

/// `<home>/owner_binding_ends.json`. Outside `data/`: a reset does not remove
/// it, a wipe does (`system_data::Item::OwnerBindingEnds`).
pub const FILE: &str = "owner_binding_ends.json";

/// How often a start that holds the file puts the rows again and asks whether
/// they have concluded.
const SETTLE_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

/// The ends a reset signed, as kept in [`FILE`]. Every byte field is hex.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ends {
    /// The node whose bindings end.
    pub node: String,
    /// The owner who signed the ends.
    pub owner: String,
    /// The row ids of the bindings ended.
    pub bindings: Vec<String>,
    /// The signed `key:revocation:v1` statements, one per binding.
    pub statements: Vec<String>,
    /// The owner's own `key:record`, so the door can check the ends in a
    /// store the reset cleared (it is put first).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_key_record: Option<String>,
    /// When they were signed (POSIX ms).
    pub at_ms: u64,
}

impl Ends {
    fn binding_ids(&self) -> Vec<ciris_persist::federation::edition2::names::RowId> {
        self.bindings
            .iter()
            .filter_map(|h| hex::decode(h).ok())
            .filter_map(|b| <[u8; 32]>::try_from(b).ok())
            .map(ciris_persist::federation::edition2::names::RowId)
            .collect()
    }
    fn statement_bytes(&self) -> Vec<Vec<u8>> {
        self.statements.iter().filter_map(|h| hex::decode(h).ok()).collect()
    }
}

/// The bindings ended by a reset of this home, while its file is held or since
/// this process loaded it.
static ENDED: LazyLock<RwLock<BTreeSet<[u8; 32]>>> = LazyLock::new(|| RwLock::new(BTreeSet::new()));

/// Leave these bindings out of this node's owner reading from now on.
pub fn note_ended(ends: &Ends) {
    let mut set = ENDED.write().unwrap_or_else(std::sync::PoisonError::into_inner);
    for id in ends.binding_ids() {
        set.insert(id.0);
    }
}

/// Did a reset of this home end `binding`? Read by the owner reading, so a
/// binding that comes back over the mesh never reads as an owner here.
#[must_use]
pub fn is_ended(binding: &ciris_persist::federation::edition2::names::RowId) -> bool {
    ENDED
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .contains(&binding.0)
}

/// Sign the end of every owner binding of `node` by its owner, with the
/// owner's pen `owner_signer` (opened for the reset). `Ok(None)`: the node
/// reads no owner, so there is nothing to end. Nothing is stored here.
///
/// # Errors
/// The pen is not a key of the node's owner; a read; a draft or signature.
pub async fn sign_ends(engine: &Engine, owner_signer: &LocalSigner, node: &str) -> Result<Option<Ends>, String> {
    use ciris_persist::ask::produce::{revoke_owner_binding, GrantPlacement, KeyRevocation, Pen};
    let Some(owner) = crate::auth::ownership::node_owner(engine, node).await? else {
        return Ok(None);
    };
    let key = ciris_persist::federation::edition2::produce::composite_public_key(owner_signer)
        .await
        .map_err(|e| format!("the owner's composite key: {e}"))?;
    let kid = ciris_verify_core::edition2::thumbprint(&key);
    let pen = Pen { kid, iss: ciris_verify_core::edition2::identity_ref(&kid) };
    if !crate::auth::verify::signer_is_owner(engine, &pen.iss, &owner).await {
        return Err(format!("{} is not a key of {owner}, the owner of this node", pen.iss));
    }
    // The owner's bindings of this node: the ownership rows about it the
    // owner authored (an in-room binding is a room's delivery row, not the
    // node's owner).
    let family = ciris_verify_core::namespace_match::family_id(crate::auth::ownership::OWNERSHIP_FAMILY);
    let held = engine
        .federation_directory()
        .edition2_statements_about(&family, node)
        .await
        .map_err(|e| format!("read the owner bindings of {node}: {e}"))?;
    let mut ids: BTreeSet<ciris_persist::federation::edition2::names::RowId> = BTreeSet::new();
    for st in &held {
        if crate::room_binding::in_room_binding_of(st).is_some() {
            continue;
        }
        if let Ok(r) = ciris_persist::ask::rows::decode_statement(st) {
            if r.author.as_deref() == Some(owner.as_str()) {
                ids.insert(r.row_id);
            }
        }
    }
    let at_ms = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0);
    let mut statements = Vec::with_capacity(ids.len());
    for id in &ids {
        let draft = revoke_owner_binding(
            &pen,
            &KeyRevocation {
                revoked_key: node,
                // Revoke-all: persist does not read it on an owner's end of a
                // binding; `None` as the ruling asks.
                revoked_after_ms: None,
                // Mesh-wide, so the owner's other nodes take it.
                placement: GrantPlacement::Federation,
                cites: &[],
                trusted_through: &[],
                asserted_at_ms: at_ms,
            },
            &id.0,
        )
        .map_err(|e| format!("draft the end of binding {}: {e}", id.hex()))?;
        let sig = owner_signer
            .sign_composite(&draft.sig_structure)
            .await
            .map_err(|e| format!("sign the end of binding {}: {e}", id.hex()))?;
        statements.push(hex::encode(draft.assemble(sig)));
    }
    let owner_key_record = crate::auth::ownership::held_own_key_record(engine, &owner).await.map(hex::encode);
    Ok(Some(Ends {
        node: node.to_owned(),
        owner,
        bindings: ids.iter().map(ciris_persist::federation::edition2::names::RowId::hex).collect(),
        statements,
        owner_key_record,
        at_ms,
    }))
}

/// Keep `ends` in the home: written whole to a second file, synced, renamed
/// over the name (the reset's process exits 800 ms later).
///
/// # Errors
/// The file could not be written.
pub fn save(home: &Path, ends: &Ends) -> std::io::Result<()> {
    use std::io::Write as _;
    let body = serde_json::to_vec(ends).map_err(std::io::Error::other)?;
    let tmp = home.join(format!("{FILE}.tmp"));
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(&body)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, home.join(FILE))?;
    #[cfg(unix)]
    if let Ok(dir) = std::fs::File::open(home) {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// The ends kept in the home, if any.
///
/// # Errors
/// The file is there and cannot be read or parsed.
pub fn load(home: &Path) -> std::io::Result<Option<Ends>> {
    match std::fs::read(home.join(FILE)) {
        Ok(b) => serde_json::from_slice(&b).map(Some).map_err(std::io::Error::other),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Put the owner's key record, then each end, through the door. A row the
/// door does not take yet (its binding or key not held) is put again later.
/// Returns how many ends the door took.
pub async fn put_all(engine: &Engine, ends: &Ends) -> usize {
    if let Some(rec) = ends.owner_key_record.as_deref().and_then(|h| hex::decode(h).ok()) {
        if let Err(e) = engine.put_edition2_statement(&rec, None).await {
            tracing::debug!(error = %e, owner = %ends.owner, "owner binding ends: the owner's key record was not put");
        }
    }
    let mut taken = 0usize;
    for st in ends.statement_bytes() {
        match engine.put_edition2_statement(&st, None).await {
            Ok(_) => taken += 1,
            Err(e) => tracing::info!(error = %e, node = %ends.node, "owner binding ends: an end waits at the door; it is put again"),
        }
    }
    if taken > 0 {
        crate::mesh_runtime::wake_store().await;
    }
    taken
}

/// Have the ends concluded? Every end is held, and either a claim made here
/// stands (the node has a ROOT again) or every binding they name is held and
/// persist's owner reading over those bindings names no owner.
pub async fn concluded(engine: &Engine, ends: &Ends) -> bool {
    let dir = engine.federation_directory();
    let held = dir
        .edition2_statements_about("key:revocation", &ends.node)
        .await
        .unwrap_or_default();
    if !ends.statement_bytes().iter().all(|s| held.contains(s)) {
        return false;
    }
    if !crate::auth::bootstrap::is_first_run(engine).await {
        return true;
    }
    let ids = ends.binding_ids();
    for id in &ids {
        if dir.edition2_voices(id).await.unwrap_or_default().is_empty() {
            return false;
        }
    }
    matches!(crate::auth::ownership::owner_reading_of(dir.as_ref(), &ends.node, &ids).await, Ok(None))
}

/// What one settling step found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Settle {
    /// No file: nothing a reset ended is waiting.
    Nothing,
    /// The ends are put and have not concluded yet; the file stays.
    Waiting,
    /// They concluded; the file is removed.
    Done,
}

/// Load the file, leave its bindings out of the owner reading, put its rows,
/// and remove the file once they have concluded.
pub async fn settle_once(engine: &Engine, home: &Path) -> Settle {
    let ends = match load(home) {
        Ok(Some(e)) => e,
        Ok(None) => return Settle::Nothing,
        Err(e) => {
            // Kept, never guessed away: without it the old owner comes back.
            tracing::error!(error = %e, file = %home.join(FILE).display(), "owner binding ends: the file does not read; it is kept");
            return Settle::Waiting;
        }
    };
    note_ended(&ends);
    put_all(engine, &ends).await;
    if concluded(engine, &ends).await {
        match std::fs::remove_file(home.join(FILE)) {
            Ok(()) => {
                tracing::info!(node = %ends.node, owner = %ends.owner, "owner binding ends concluded; the file is removed");
                Settle::Done
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Settle::Done,
            Err(e) => {
                tracing::warn!(error = %e, "owner binding ends concluded and the file could not be removed");
                Settle::Waiting
            }
        }
    } else {
        Settle::Waiting
    }
}

/// At the node's start, right after its own key record is put and before
/// anything reads who owns the node: settle once, and keep settling in the
/// background while the ends wait.
pub async fn apply_at_start(engine: &std::sync::Arc<Engine>, home: &Path) {
    if settle_once(engine, home).await != Settle::Waiting {
        return;
    }
    tracing::warn!(
        file = %home.join(FILE).display(),
        "owner binding ends of a reset are waiting: this node reads UNOWNED until somebody claims it; \
         the ends are put again until they conclude"
    );
    let engine = std::sync::Arc::clone(engine);
    let home = home.to_path_buf();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(SETTLE_EVERY).await;
            if settle_once(&engine, &home).await != Settle::Waiting {
                break;
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_file_round_trips_and_a_missing_file_is_none() {
        let home = std::env::temp_dir().join(format!(
            "ciris-ends-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        std::fs::create_dir_all(&home).unwrap();
        assert!(load(&home).unwrap().is_none());
        let ends = Ends {
            node: "urn:node-alice".into(),
            owner: "urn:alice".into(),
            bindings: vec!["ab".repeat(32)],
            statements: vec!["cd".repeat(8)],
            owner_key_record: None,
            at_ms: 1,
        };
        save(&home, &ends).unwrap();
        assert_eq!(load(&home).unwrap(), Some(ends.clone()));
        note_ended(&ends);
        assert!(is_ended(&ciris_persist::federation::edition2::names::RowId([0xab; 32])));
        assert!(!is_ended(&ciris_persist::federation::edition2::names::RowId([0xac; 32])));
        let _ = std::fs::remove_dir_all(&home);
    }
}
