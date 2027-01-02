//! This node's own log of what was registered with it: a Transparency Service
//! (CC 2.7.11, CC 5.3.1), run under the node's key.
//!
//! It is a tree of hashes (RFC 9162) over the statements it was handed, in their
//! order. A receipt says that a statement stands in the tree, and where. "Every
//! root a service issues a Receipt under MUST be consistent with every root it
//! issued one under before" (CC 5.3.1.1), so
//!
//! - the file lies beside the node's key and not in the data folder: "Start
//!   over" keeps the key, and another tree under the same key would be a second
//!   log of one service;
//! - a line is on the disk before the receipt that counts on it is signed;
//! - where a receipt of this node is held that the file does not bear out (it is
//!   gone, or an older copy was put back), nothing more is registered.

use std::fs::{File, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Result};
use ciris_persist::federation::edition2::produce::composite_public_key;
use ciris_persist::prelude::Engine;
use ciris_verify_core::edition2::receipt::{
    assemble_receipt, inclusion_proof, leaf_of, receipt_protected, receipt_to_be_signed, statement_sub, tree_root,
    verify_receipt, ReceiptClaims, ReceiptKey, ALG_COMPOSITE,
};
use ciris_verify_core::edition2::{identity_ref, thumbprint, Digest32};
use ciris_verify_core::transparency::hash_leaf;
use serde::{Deserialize, Serialize};

/// One leaf, as a line of the file.
#[derive(Serialize, Deserialize)]
struct Line {
    /// The hash of the statement as its signer made it.
    leaf: String,
    /// When it came.
    at_ms: u64,
}

/// What the file holds.
struct Tree {
    leaves: Vec<Digest32>,
    /// How much of the file is whole lines. What stands behind them is a write
    /// that was cut off; no receipt counts on it.
    whole: u64,
}

/// The log.
pub(super) struct Log {
    at: PathBuf,
    one_at_a_time: tokio::sync::Mutex<()>,
}

/// Why a statement was not registered.
pub(super) enum NotRegistered {
    /// The file is not the tree that receipts were issued for.
    NotWhole,
    Failed(anyhow::Error),
}

impl<E: Into<anyhow::Error>> From<E> for NotRegistered {
    fn from(e: E) -> Self {
        Self::Failed(e.into())
    }
}

impl Log {
    /// The log of the node whose key lies in `identity_dir`.
    pub(super) fn beside(identity_dir: &Path) -> Self {
        Self { at: identity_dir.join("unit_log.jsonl"), one_at_a_time: tokio::sync::Mutex::new(()) }
    }

    /// How many statements it holds.
    ///
    /// # Errors
    /// The file does not read.
    pub(super) fn len(&self) -> io::Result<usize> {
        Ok(self.tree()?.leaves.len())
    }

    /// Register `statement` and answer its receipt, signed by `node`. `issued`
    /// are the receipts that are held, each behind its statement: those of this
    /// node have to fit the file.
    ///
    /// # Errors
    /// [`NotRegistered`].
    pub(super) async fn register(&self, node: &Engine, statement: &[u8], issued: &[(Vec<u8>, Vec<u8>)]) -> Result<Vec<u8>, NotRegistered> {
        let _one = self.one_at_a_time.lock().await;
        let key = composite_public_key(node.composite_signer("ciris_server.units.log")?).await?;
        let kid = thumbprint(&key);
        let key = ReceiptKey::Composite(key);
        let mut tree = self.tree()?;
        for (statement, receipt) in issued {
            let Ok(ours) = verify_receipt(statement, receipt, &key) else { continue };
            let then = usize::try_from(ours.tree_size).ok().and_then(|n| tree.leaves.get(..n));
            if then.is_none_or(|leaves| tree_root(leaves) != ours.root) {
                return Err(NotRegistered::NotWhole);
            }
        }
        let now_ms = crate::rooms::now_ms();
        let leaf = hash_leaf(&leaf_of(statement).map_err(|e| anyhow!("no statement: {}", e.token()))?);
        // One that is there already was registered when its receipt was not signed.
        let place = match tree.leaves.iter().position(|l| *l == leaf) {
            Some(place) => place,
            None => {
                self.append(tree.whole, &Line { leaf: hex::encode(leaf), at_ms: now_ms })?;
                tree.leaves.push(leaf);
                tree.leaves.len() - 1
            }
        };
        let proof = inclusion_proof(place, &tree.leaves).ok_or_else(|| anyhow!("the leaf is not in the tree"))?;
        let protected = receipt_protected(
            ALG_COMPOSITE,
            &ReceiptClaims {
                kid: Some(kid.to_vec()),
                iss: Some(identity_ref(&kid)),
                sub: statement_sub(statement),
                iat: Some(now_ms / 1000),
            },
        );
        let signed = node.sign_composite(&receipt_to_be_signed(&protected, &tree_root(&tree.leaves))).await?;
        Ok(assemble_receipt(&protected, &[proof], &signed))
    }

    fn tree(&self) -> io::Result<Tree> {
        let text = match std::fs::read_to_string(&self.at) {
            Ok(text) => text,
            Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(e),
        };
        let whole = text.rfind('\n').map_or(0, |end| end + 1);
        let leaf = |line: &str| -> io::Result<Digest32> {
            let line: Line = serde_json::from_str(line)?;
            let bytes = hex::decode(line.leaf).map_err(io::Error::other)?;
            bytes.try_into().map_err(|_| io::Error::other("a leaf is no digest"))
        };
        Ok(Tree { leaves: text[..whole].lines().map(leaf).collect::<io::Result<_>>()?, whole: whole as u64 })
    }

    /// Write `line` behind the first `whole` bytes, and have it on the disk.
    fn append(&self, whole: u64, line: &Line) -> io::Result<()> {
        let folder = self.at.parent().unwrap_or(Path::new("."));
        std::fs::create_dir_all(folder)?;
        let mut file = OpenOptions::new().create(true).truncate(false).write(true).open(&self.at)?;
        file.set_len(whole)?;
        file.seek(SeekFrom::End(0))?;
        let mut bytes = serde_json::to_vec(line)?;
        bytes.push(b'\n');
        file.write_all(&bytes)?;
        file.sync_all()?;
        // A new file's name has to last as well. Not every system can say so.
        let _ = File::open(folder).and_then(|f| f.sync_all());
        Ok(())
    }
}
