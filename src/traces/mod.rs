//! 0.6 — **the agent's reasoning traces, on the node's own store**
//! (FSD/SERVER_0_6_TRACES_LOCAL.md; rev 15: FSD/SERVER_0_6_REV15_CHECKPOINT_47_0_0.md).
//!
//! 0.5 carried this path in the in-tree `ciris-lens-core` crate (capture →
//! seal → bound-hybrid sign → `receive_and_persist`). 0.6 deleted the crate;
//! this module restores the part an agent needs on its own node, on persist
//! 62.0.2's two trace doors:
//!
//! 1. [`capture`] — the partial-trace assembler (lens-core `capture/partial.rs`
//!    and `capture/event.rs`, trimmed): component events keyed by
//!    `thought_id`, a per-`(thought, event)` `attempt_index` carried inside
//!    `data`, sealed when `ACTION_RESULT` lands, stamped with
//!    [`trace_schema_version`]. The config-fallback consent gate (no consent
//!    timestamp → `consent_blocked`).
//! 2. [`store`] — **the local path, every trace**: `Engine::keep_trace_local`
//!    keeps the trace as the agent emitted it (no scrub, no named-entity
//!    requirement, no signed row; it never crosses to a peer), and the local
//!    reads over its `trace_events` rows. Federation scope only; any other is
//!    refused `trace_local_scope_unsupported`.
//! 3. [`share`] / [`seal`] — **the share path, only for a trace re-stamped to
//!    federation level for sharing**: persist's `seal_trace_row` (scrub at the
//!    level, JCS blob, the `trace:complete:v1` row signed by the AGENT's key;
//!    persist's door refuses any other signer kind, `trace_signer_not_agent`)
//!    through the batch door. 0.6 has no share trigger: nothing calls it.
//! 4. [`legacy`] — a pure verifier for the 0.5 form (`trace_schema_version`
//!    3.0.0 / 3.1.x with a bound-hybrid signature on the trace), which persist
//!    v62's door no longer admits (`earlier_form_object`).
//!
//! A component's `data` is carried as the agent built it, with exactly 0.5's
//! two substrate touches: `attempt_index` injected, and lens-core's
//! `strip_empty` (null / "" / [] / {} members dropped). The server adds no
//! other member and filters none by level (the per-level egress rule is the
//! agent's). Only the share path's scrub changes a trace's text.

pub mod capture;
pub mod legacy;
pub mod routes;
pub mod seal;
pub mod share;
pub mod store;

#[cfg(feature = "python")]
pub(crate) mod py;

/// The `trace_schema_version` stamp the next trace format asks for: the
/// "3.2.0" format (deployment_profile.trace_format_version "3.2.0") carries
/// RATCHET's E1–E5 members; major 3 keeps the JCS canonicalizer.
pub const NEXT_TRACE_SCHEMA_VERSION: &str = "3.2.0";

/// The stamp while persist does not admit [`NEXT_TRACE_SCHEMA_VERSION`]: the
/// newest JCS-epoch label persist v62.0 admits (3.1.1, the LLM_CALL
/// `context_manifest` with its `facts`).
pub const FALLBACK_TRACE_SCHEMA_VERSION: &str = "3.1.1";

/// **The one place the server chooses its `trace_schema_version` stamp**:
/// [`NEXT_TRACE_SCHEMA_VERSION`] once persist's batch door admits it
/// (`ciris_persist::schema::SUPPORTED_VERSIONS`), [`FALLBACK_TRACE_SCHEMA_VERSION`]
/// until then. persist v62.0.0 refuses a "3.2.0" batch
/// `schema_unsupported_version`; the stamp follows persist's constant, so it
/// moves when the persist pin does, with no server change.
#[must_use]
pub fn trace_schema_version() -> &'static str {
    if ciris_persist::schema::SUPPORTED_VERSIONS.contains(&NEXT_TRACE_SCHEMA_VERSION) {
        NEXT_TRACE_SCHEMA_VERSION
    } else {
        FALLBACK_TRACE_SCHEMA_VERSION
    }
}

/// What this server's trace path offers, for a producer deciding what to
/// emit: the stamp, the `trace_format_version` values persist's gate has a
/// schema for (a trace declaring any other is refused
/// `schema_unsupported_trace_format`), and the `trace_schema_version` labels
/// persist admits.
#[must_use]
pub fn capabilities() -> serde_json::Value {
    serde_json::json!({
        "trace_schema_version": trace_schema_version(),
        "next_trace_schema_version": NEXT_TRACE_SCHEMA_VERSION,
        "supported_trace_schema_versions": ciris_persist::schema::SUPPORTED_VERSIONS,
        "vendored_trace_formats": ciris_persist::schema::trace_format::VENDORED_TRACE_FORMATS,
        "levels": ["generic", "detailed", "full_traces"],
        "carries_data_verbatim": true,
        "local_path": "keep_trace_local (unscrubbed, no signed row, federation scope only)",
        "share_path": "seal_trace_row + the batch door (scrubbed at the level; no automatic caller in 0.6)",
    })
}
