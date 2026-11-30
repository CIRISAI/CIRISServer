//! **The one door to the storage backend — and the reason there is one.**
//!
//! persist enforces backend parity with TRAITS. Every capability is a `*Service`
//! trait implemented by `SqliteBackend`, `PostgresBackend` and `MemoryBackend`
//! alike, so adding a method is a compile error in every backend that has not
//! implemented it. Parity is a type error, not a discipline.
//!
//! A consumer only loses that guarantee by reaching PAST the trait for a
//! concrete backend — `engine.sqlite_backend()` — which is exactly what this
//! crate did in 30 places. The cost was not theoretical:
//!
//! - `src/safety/{watchlist,named,moderation,age,infohazard}.rs` — twelve sites.
//!   Every one of them silently returned "no directory" on a PostgreSQL node, so
//!   watchlists, named-entity promotion, moderation duties, age assurance and
//!   infohazard flags were **exempt on postgres**. Not degraded — absent, and
//!   quiet about it.
//! - `src/auth/store.rs` — auth itself, which killed the process at boot
//!   (CIRISServer#397) rather than failing quietly. That one was loud only by
//!   luck: `bootstrap_if_needed`'s `Err` arm fails the boot deliberately.
//! - `src/scorer.rs` — the capacity scorer, observed failing on **every cadence**
//!   on the postgres scout node: 21 ticks, 21 failures, no capacity attestations
//!   ever emitted.
//!
//! ## Which door to use
//!
//! **Most reads and writes already have a backend-agnostic accessor and need
//! nothing from this module.** Prefer them, in this order:
//!
//! 1. `engine.federation_directory()` → `Arc<dyn FederationDirectory>`. The big
//!    one: ~200 methods, every backend, no `Option`. Twelve safety sites and five
//!    auth sites moved here verbatim — the migration DELETED a failure path each
//!    time, because the directory is always present.
//! 2. `Engine`'s own thin dispatch methods (`list_attestations`, …), which exist
//!    so "co-resident Rust consumers don't `match` on the backend themselves".
//!
//! This module exists only for the surfaces where persist declares a trait that
//! every backend implements but exposes **no accessor** for it. Today that is
//! [`ReadEngine`](ciris_persist::ceg::ReadEngine) — five methods, implemented by
//! sqlite, postgres AND memory, reachable through no `Engine` method at all. So
//! `sqlite_backend()` was the only door, and the SQLite-only gate was forced
//! rather than chosen.
//!
//! ## Why an enum and not `dyn`
//!
//! `ReadEngine`'s methods return `impl Future`, so the trait is not
//! dyn-compatible — the same constraint that shaped `auth::store`'s
//! `AuthCertBackend`. An enum has the better property anyway: **a third backend
//! is a compile error here**, rather than a runtime `None` in production.
//!
//! ## Upstream
//!
//! The durable fix is persist exposing `ReadEngine` the way it already exposes
//! `federation_directory()` — a dispatch over its own `BackendDispatch`. This
//! module is the local stand-in until then, and is deliberately small so it
//! deletes cleanly.

use crate::gone::persist::ceg::{Error, TraceCursor, TraceListPage};
use std::sync::Arc;

use crate::gone::persist::prelude::{CallerScope, Engine, TraceFilter};

/// Page trace summaries on whichever backend this Engine actually has.
///
/// The scoring corpus read. Before this existed the scorer asked for SQLite by
/// name and returned `Err("capacity scorer requires a SQLite-backed Engine")` on
/// every pass of every postgres node — so those nodes never scored an agent and
/// never emitted a `capacity:*` attestation, while the node itself looked
/// healthy.
pub async fn list_trace_summaries(
    engine: &Engine,
    filter: TraceFilter,
    cursor: Option<TraceCursor>,
    limit: i64,
    scope: CallerScope,
) -> Result<TraceListPage, Error> {
    use crate::gone::persist::prelude::ReadEngine as _;

    // persist's `postgres` feature is enabled ONLY on Linux (Cargo.toml
    // `[target.'cfg(target_os = "linux")'.dependencies]`), so `PostgresBackend`
    // does not exist elsewhere and neither may this arm.
    #[cfg(target_os = "linux")]
    if let Some(pg) = engine.postgres_backend() {
        return pg.list_trace_summaries(filter, cursor, limit, scope).await;
    }
    if let Some(sq) = engine.sqlite_backend() {
        return sq.list_trace_summaries(filter, cursor, limit, scope).await;
    }
    Err(Error::Backend(
        "this Engine has no read-capable backend (expected SQLite or PostgreSQL) — \
         trace reads, and therefore capacity scoring, are unavailable on this node"
            .to_string(),
    ))
}

/// Exact distinct-trace count for a filter — the receipt's number
/// ([`crate::trace_receipt`]). Same one door as
/// [`list_trace_summaries`]: asking a backend by name here is how a postgres
/// node came to answer `Err` on every scorer pass.
pub async fn count_traces(
    engine: &Engine,
    filter: TraceFilter,
    scope: CallerScope,
) -> Result<i64, Error> {
    use crate::gone::persist::prelude::ReadEngine as _;

    #[cfg(target_os = "linux")]
    if let Some(pg) = engine.postgres_backend() {
        return pg.count_traces(filter, scope).await;
    }
    if let Some(sq) = engine.sqlite_backend() {
        return sq.count_traces(filter, scope).await;
    }
    Err(Error::Backend(
        "this Engine has no read-capable backend (expected SQLite or PostgreSQL) — \
         trace counts are unavailable on this node"
            .to_string(),
    ))
}

/// One trace summary by id, or `None` — the receipt's "do you hold THIS one"
/// ([`crate::trace_receipt`]). Same door as the other two.
pub async fn get_trace_summary(
    engine: &Engine,
    trace_id: &str,
    scope: CallerScope,
) -> Result<Option<crate::gone::persist::prelude::TraceSummary>, Error> {
    use crate::gone::persist::prelude::ReadEngine as _;

    #[cfg(target_os = "linux")]
    if let Some(pg) = engine.postgres_backend() {
        return pg.get_trace_summary(trace_id, scope).await;
    }
    if let Some(sq) = engine.sqlite_backend() {
        return sq.get_trace_summary(trace_id, scope).await;
    }
    Err(Error::Backend(
        "this Engine has no read-capable backend (expected SQLite or PostgreSQL) — \
         trace lookups are unavailable on this node"
            .to_string(),
    ))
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
/// 1. `CIRIS_DEVICE_CLASS`, when it names a class in persist's vocabulary (the
///    desktop launcher sets `laptop`; an operator may set anything valid);
/// 2. an Android or iOS build: `phone` (the mobile apps embed the node);
/// 3. otherwise `server` (a headless install, the canonical).
#[must_use]
pub fn host_device_class() -> &'static str {
    use crate::gone::persist::federation::types::device_class;
    if let Ok(v) = std::env::var("CIRIS_DEVICE_CLASS") {
        let v = v.trim().to_ascii_lowercase();
        if let Some(known) = device_class::ALL.iter().find(|c| **c == v) {
            return known;
        }
        tracing::warn!(
            value = %v,
            "CIRIS_DEVICE_CLASS names no device class ({:?}) — ignored",
            device_class::ALL
        );
    }
    if cfg!(any(target_os = "android", target_os = "ios")) {
        return device_class::PHONE;
    }
    device_class::SERVER
}

/// This node's content-KEM occurrence for `owner_key_id`, provisioned through
/// edge's `provision_engine_occurrence` — which needs
/// `FederationDirectory + BlobStorage` (the content-KEM identity lives on the
/// blob side), and `Engine::federation_directory()` is only the former. The
/// concrete-backend reach lives here, behind the one door, like every other
/// (`tests/backend_parity.rs`). Returns `(me, how)`: the occurrence key and
/// `created` / `already_current` / `migrated`. See
/// `contacts_chat::ensure_owner_content_occurrence` for why the keys are the
/// engine's and not the keystore's (CIRISServer#596).
pub async fn provision_engine_occurrence(
    engine: &Arc<Engine>,
    owner_key_id: &str,
) -> Result<(String, &'static str), String> {
    #[cfg(target_os = "linux")]
    if let Some(pg) = engine.postgres_backend() {
        return provision_with(engine, &**pg, owner_key_id).await;
    }
    if let Some(sq) = engine.sqlite_backend() {
        return provision_with(engine, &**sq, owner_key_id).await;
    }
    Err("this Engine has no read-capable backend (expected SQLite or PostgreSQL)".into())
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
///   provisions the occurrence under it (see `provision_with`).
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
pub async fn blob_holder_count(engine: &Engine, sha256: &[u8; 32]) -> Result<usize, String> {
    use crate::gone::persist::federation::blobs::BlobStorage as _;
    #[cfg(target_os = "linux")]
    if let Some(pg) = engine.postgres_backend() {
        return pg
            .list_holders(sha256)
            .await
            .map(|h| h.len())
            .map_err(|e| format!("list_holders: {e}"));
    }
    if let Some(sq) = engine.sqlite_backend() {
        return sq
            .list_holders(sha256)
            .await
            .map(|h| h.len())
            .map_err(|e| format!("list_holders: {e}"));
    }
    Err("this Engine has no read-capable backend (expected SQLite or PostgreSQL)".into())
}

async fn provision_with<B>(
    engine: &Engine,
    backend: &B,
    owner_key_id: &str,
) -> Result<(String, &'static str), String>
where
    B: crate::gone::persist::federation::FederationDirectory
        + crate::gone::persist::federation::blobs::BlobStorage,
{
    todo!("0.6 rev1: provision_with used a substrate API that is gone ([E0061] this function takes 0 arguments but 5 arguments were supplied)")
}






/// **The blob durability pass's interval** — `CIRIS_DURABILITY_INTERVAL_SECS`,
/// for an operator to set on the one node where the pass is expensive.
///
/// Edge's pass issues one custody read per blob × device × audience node. On a
/// node that acks every blob (the canonical) that count grows with the square
/// of the corpus: at the edge default (15 min) it was the canonical's read
/// storm, ~30 min after every boot (CIRISPersist#1177; the call count itself is
/// CIRISEdge#933). The bridge sets this on the canonical; every other node keeps
/// edge's default. Unset or unparseable → `default`; `0` or `off` → `None` (no
/// pass); `N` → `N` seconds, floored at one minute. The re-file horizon is 24 h,
/// so an hour keeps repair well inside it.
fn durability_interval(
    env: Option<&str>,
    default: Option<std::time::Duration>,
) -> Option<std::time::Duration> {
    match env.map(str::trim) {
        Some("0") | Some("off") => None,
        Some(v) => v
            .parse::<u64>()
            .map_or(default, |n| Some(std::time::Duration::from_secs(n.max(60)))),
        None => default,
    }
}


/// This engine's content-KEM pubkeys (the identity persist mints and seals
/// itself, CIRISPersist#848) — what a signed occurrence carries as
/// `encryption_pubkeys` so a far node's DEK cascade can wrap to it. `None` when
/// the Engine has no read-capable backend.
pub async fn content_kem_pubkeys(
    engine: &Engine,
) -> Result<Option<crate::gone::persist::federation::EncryptionPubkeys>, String> {
    use crate::gone::persist::federation::blobs::BlobStorage;
    let kem = {
        #[cfg(target_os = "linux")]
        if let Some(pg) = engine.postgres_backend() {
            return pg
                .load_or_init_content_kem_identity()
                .await
                .map(|k| {
                    Some(crate::gone::persist::federation::EncryptionPubkeys {
                        x25519_base64: k.x25519_pubkey_b64,
                        ml_kem_768_base64: k.ml_kem_768_pubkey_b64,
                    })
                })
                .map_err(|e| format!("load the content-KEM identity: {e}"));
        }
        match engine.sqlite_backend() {
            Some(sq) => sq
                .load_or_init_content_kem_identity()
                .await
                .map_err(|e| format!("load the content-KEM identity: {e}"))?,
            None => return Ok(None),
        }
    };
    Ok(Some(crate::gone::persist::federation::EncryptionPubkeys {
        x25519_base64: kem.x25519_pubkey_b64,
        ml_kem_768_base64: kem.ml_kem_768_pubkey_b64,
    }))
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
        std::env::remove_var("CIRIS_DEVICE_CLASS");
        assert_eq!(fallback, host_device_class(), "an unknown class is ignored");
        let expected = if cfg!(any(target_os = "android", target_os = "ios")) {
            "phone"
        } else {
            "server"
        };
        assert_eq!(host_device_class(), expected, "unset: the build decides");
    }
}

#[cfg(test)]
mod durability_interval_tests {
    use super::durability_interval;
    use std::time::Duration;

    #[test]
    fn the_operator_sets_the_canonicals_durability_pass_and_everyone_else_keeps_the_default() {
        let d = Some(Duration::from_secs(900));
        assert_eq!(durability_interval(None, d), d, "unset: edge's default");
        assert_eq!(
            durability_interval(Some("3600"), d),
            Some(Duration::from_secs(3600))
        );
        assert_eq!(durability_interval(Some("off"), d), None);
        assert_eq!(durability_interval(Some("0"), d), None);
        assert_eq!(
            durability_interval(Some("5"), d),
            Some(Duration::from_secs(60)),
            "floored"
        );
        assert_eq!(durability_interval(Some("junk"), d), d);
    }
}
