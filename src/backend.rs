//! **What the server asks of the store that is no statement**: the trace
//! summaries, and the keys this node's own content is sealed to.
//!
//! Each goes through a door of the Engine that says what is wanted and not which
//! store is behind it. Until 0.7.13 they asked for SQLite or Postgres by name, and
//! what was asked for only one of them was missing on the other without a word:
//! twelve safety checks, sign-in itself (CIRISServer#397), the capacity scorer.
//! `tests/backend_parity.rs` keeps it that way.

use crate::gone::persist::ceg::{Error, TraceCursor, TraceListPage};
use std::sync::Arc;

use crate::gone::persist::prelude::{CallerScope, Engine, TraceFilter};

/// Page trace summaries: what the capacity scorer reads.
///
/// # Errors
/// The store's.
pub async fn list_trace_summaries(
    engine: &Engine,
    filter: TraceFilter,
    cursor: Option<TraceCursor>,
    limit: i64,
    scope: CallerScope,
) -> Result<TraceListPage, Error> {
    engine.list_trace_summaries(filter, cursor, limit, scope).await
}

/// **What kind of device this node is** (persist v53 S1, CC 3.3.7): replication
/// of a person's SELF and FAMILY content follows each occurrence's
/// `device_class`, and a server-class node (`server`, `embedded`, `service`,
/// `agent`) no longer receives it. Every owned node was provisioned as
/// `server` until 0.5.220 — a person's phone and laptop included, since the
/// client apps embed this server — so under S1 they would have lost their own
/// notes and self files.
///
/// Resolution, first match wins:
/// 1. `CIRIS_DEVICE_CLASS`, when it names one of the classes a node can have
///    (the desktop launcher sets `laptop`). `agent` is none of them: it stands
///    only under an agent's own identity (CC 2.6.1.4), and a node's row that
///    states it concludes nothing;
/// 2. an Android or iOS build: `phone` (the mobile apps embed the node);
/// 3. otherwise `server` (a headless install, the canonical).
#[must_use]
pub fn host_device_class() -> &'static str {
    use crate::gone::persist::federation::types::device_class;
    if let Ok(v) = std::env::var("CIRIS_DEVICE_CLASS") {
        let v = v.trim().to_ascii_lowercase();
        if let Some(known) = device_class::ALL.iter().find(|c| **c == v && **c != device_class::AGENT) {
            return known;
        }
        tracing::warn!(
            value = %v,
            "CIRIS_DEVICE_CLASS names no class a node can have ({:?} without `agent`) — ignored",
            device_class::ALL
        );
    }
    if cfg!(any(target_os = "android", target_os = "ios")) {
        return device_class::PHONE;
    }
    device_class::SERVER
}

/// This node's content-KEM occurrence for `owner_key_id`: the 0.5 provisioning
/// call is not in persist since 62, and says so.
///
/// # Errors
/// Always, by name.
pub async fn provision_engine_occurrence(_engine: &Arc<Engine>, _owner_key_id: &str) -> Result<(String, &'static str), String> {
    Err("backend.provision_awaits_persist: the 0.5 provisioning call is not in persist 62".into())
}

/// **The key this node's content-KEM occurrence is provisioned under — and
/// therefore the key every file on this node must be OPENED as.**
///
/// One answer for both sides. The grant a seal wraps is addressed to an
/// OCCURRENCE key id, and persist's read door authorizes the viewer by that id
/// (`get_at_rest_grant(sha, viewer)` / `community_dek_has_member_grant(.., viewer)`).
/// So the reader must present exactly the id the writer provisioned:
///
/// - on a single-identity install that is `engine.local_derived_key_id()`;
/// - on an actor/node SPLIT install it is the WIRE node key, because that is
///   the key the owner-binding names and [`provision_engine_occurrence`]
///   provisions the occurrence under it .
///
/// Until 0.5.216 the drive opened as `engine.local_derived_key_id()` — the
/// ACTOR on a split — and asked for a grant nothing had ever been wrapped to:
/// every file a split node wrote read `not_granted` on the node that wrote it.
pub async fn content_occurrence_key_id(engine: &Engine) -> Result<String, String> {
    if let Some(wire) = crate::node_key::wire_identity() {
        return Ok(wire.to_owned());
    }
    engine
        .local_derived_key_id()
        .await
        .map_err(|e| format!("resolve this node's derived key id: {e:#}"))
}

/// How many LIVE `holds_bytes` claims name `sha` — the substrate's
/// federation-discovery answer (`BlobStorage::list_holders`, CEG §10.1.2 TTL).
///
/// Behind this door because `list_holders` is a `BlobStorage` trait method with
/// no `Engine` facade. For `self` / `family` bytes it is structurally ZERO:
/// CC 5.2 — no holder claim is ever emitted at those scopes, so "how many of my
/// devices hold it" is not something the substrate records. Callers report that
/// rather than a misleading 0.
pub async fn blob_holder_count(_engine: &Engine, _sha256: &[u8; 32]) -> Result<usize, String> {
    // persist 62.0.0 removed `BlobStorage::list_holders` with no replacement
    // ("No holder listing", ADOPTION_62 named limits).
    Err("list_holders: no holder listing in persist 62.0".into())
}

/// This engine's content-KEM pubkeys (the identity persist mints and seals
/// itself, CIRISPersist#848) — what a signed occurrence carries as
/// `encryption_pubkeys` so a far node's DEK cascade can wrap to it.
///
/// # Errors
/// The key pair does not open, or is lost.
pub async fn content_kem_pubkeys(engine: &Engine) -> Result<Option<crate::gone::persist::federation::EncryptionPubkeys>, String> {
    engine.content_encryption_pubkeys().await.map(Some).map_err(|e| format!("load the content-KEM identity: {e}"))
}

#[cfg(test)]
mod host_device_class_tests {
    use super::host_device_class;

    /// One test, not three: it sets a process-wide variable.
    #[test]
    fn the_override_wins_when_valid_and_the_build_decides_otherwise() {
        std::env::set_var("CIRIS_DEVICE_CLASS", "laptop");
        assert_eq!(
            host_device_class(),
            "laptop",
            "the desktop launcher's value"
        );
        std::env::set_var("CIRIS_DEVICE_CLASS", " Phone ");
        assert_eq!(host_device_class(), "phone", "trimmed and case-folded");
        std::env::set_var("CIRIS_DEVICE_CLASS", "toaster");
        let fallback = host_device_class();
        std::env::set_var("CIRIS_DEVICE_CLASS", "agent");
        let agent = host_device_class();
        std::env::remove_var("CIRIS_DEVICE_CLASS");
        assert_eq!(fallback, host_device_class(), "an unknown class is ignored");
        assert_eq!(agent, host_device_class(), "a node is no agent (CC 2.6.1.4)");
        let expected = if cfg!(any(target_os = "android", target_os = "ios")) {
            "phone"
        } else {
            "server"
        };
        assert_eq!(host_device_class(), expected, "unset: the build decides");
    }
}

