//! **The trust root's later versions, shipped in the release** (0.7.5).
//!
//! Persist bakes only the anchor of the trust root: version 1 of the
//! humanity accord (`cb9ada31…`). A later version is counted by the holders
//! the version before it seats, and is valid from any node (CC 5.3.4; the
//! owner's ruling of 2026-12-18: persist re-bakes only when the anchor
//! changes, successors spread, and each server release ships the newest head
//! chain so a node reaches the new serve nodes even when the first one is
//! gone).
//!
//! Version 2 (`90da03f1…`, 2026-12-20) adds two serve nodes and changes
//! nothing else. It was signed by two of the three holders and imported on
//! the three serve nodes by hand. The mesh does not carry it: from edge
//! 47.5.3 a node sends only the first bundle of its trust root at the start
//! of a link and no later one, because a node on persist 62.10 or older that
//! is handed a second bundle reads its trust root as undecided at its next
//! start (2026-12-20). Before that, edge carried a bundle only among the
//! first frames of a new link. So this release carries version 2, and a node
//! offers it to its own store at start.
//!
//! What a start does ([`offer`]):
//! - a store that already holds version 2 is left alone;
//! - a store whose trust root is another lineage (a test genesis, a node
//!   before genesis) is left alone and nothing is written;
//! - a store on version 1 is offered the six statements through persist's
//!   bundle door (`Engine::put_genesis_bundle`), which verifies them under
//!   the holders version 1 seats and refuses them whole otherwise.
//!
//! No acceptance is written. On persist 63.2.1 a node that holds version 2
//! still counts version 1's serve nodes; the persist release on Kernel 0.8
//! counts version 2 on every node that holds it. A refusal never stops the
//! start: it is logged with the door's reason, and the node runs on what it
//! holds.
use ciris_persist::Engine;

/// The body `genesis-ceremony check-amend --import-out` wrote for version 2,
/// byte for byte the file imported on the serve nodes
/// (sha256 `04b4d7cbf1cf5693e9f3456a3fc8582b9bb07c78a5e137cbc1cd76bfcb21c977`):
/// `{"statements": [six hex strings]}`, the two rows of each added serve node
/// and the two holders' voices.
pub const HUMANITY_ACCORD_V2_BODY: &str = include_str!("../assets/trust_root/humanity-accord-v2.json");

/// Version 1's object id: the anchor persist bakes.
pub const HUMANITY_ACCORD_V1: &str = "cb9ada31fbce34103a8b01acecc67bbb8cb0e96c1210bb83e40c5f34d8e6deb5";
/// Version 2's object id.
pub const HUMANITY_ACCORD_V2: &str = "90da03f1032cec66636a55488ddd578258901444a808bd3d6493f5185641042b";

/// What [`offer`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Offered {
    /// The store already held version 2.
    Held,
    /// Version 2 was put: the door placed this many bundles.
    Placed(usize),
    /// The store's trust root is not the humanity accord's version 1 (a test
    /// genesis, another lineage, nothing held): nothing was offered.
    NotThisLineage,
    /// The door refused the statements; the reason is the door's.
    Refused(String),
    /// The store could not be read.
    Unreadable(String),
}

/// The shipped statements of version 2.
///
/// # Errors
/// The body is not `{"statements": [hex, …]}`. It is a compiled-in file, so
/// this is a build fault, and the test reads it.
pub fn v2_statements() -> Result<Vec<Vec<u8>>, String> {
    #[derive(serde::Deserialize)]
    struct Body {
        statements: Vec<String>,
    }
    let b: Body = serde_json::from_str(HUMANITY_ACCORD_V2_BODY).map_err(|e| format!("the shipped trust root is not JSON: {e}"))?;
    b.statements
        .iter()
        .map(|h| hex::decode(h).map_err(|e| format!("a shipped statement is not hex: {e}")))
        .collect()
}

fn id_of(hex_id: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    // A compiled-in constant of 64 hex digits; the test checks both.
    if let Ok(v) = hex::decode(hex_id) {
        if v.len() == 32 {
            out.copy_from_slice(&v);
        }
    }
    out
}

/// Offer the shipped version 2 to this node's store. Never fails the start.
pub async fn offer(engine: &Engine) -> Offered {
    let held = match engine.genesis_in_force().await {
        Ok(f) => f,
        Err(e) => {
            tracing::warn!(error = %e, "trust root: the store could not be read, so the shipped version 2 was not offered");
            return Offered::Unreadable(e.to_string());
        }
    };
    let (v1, v2) = (id_of(HUMANITY_ACCORD_V1), id_of(HUMANITY_ACCORD_V2));
    if held.valid.iter().any(|b| b.object_id == v2) {
        tracing::debug!("trust root: version 2 is already held");
        return Offered::Held;
    }
    if !held.valid.iter().any(|b| b.object_id == v1) {
        tracing::info!(
            held = held.valid.len(),
            "trust root: this store is not on the humanity accord's version 1, so the shipped version 2 is not offered"
        );
        return Offered::NotThisLineage;
    }
    let statements = match v2_statements() {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(error = %e, "trust root: the shipped version 2 cannot be read");
            return Offered::Refused(e);
        }
    };
    match engine.put_genesis_bundle(&statements, None).await {
        Ok(a) => {
            tracing::info!(
                version = 2,
                object_id = HUMANITY_ACCORD_V2,
                placed = a.placed.len(),
                "trust root: version 2, shipped in this release, is now held (two more serve nodes; the node counts \
                 them from the persist release that counts a held successor)"
            );
            crate::mesh_runtime::wake_store().await;
            Offered::Placed(a.placed.len())
        }
        Err(e) => {
            tracing::warn!(
                error = %e,
                "trust root: the store refused the shipped version 2; the node runs on the trust root it holds"
            );
            Offered::Refused(e.to_string())
        }
    }
}
