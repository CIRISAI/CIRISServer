//! 0.6 — **the agent's reasoning traces, on the node's own store**
//! (FSD/SERVER_0_6_TRACES_LOCAL.md).
//!
//! 0.5 carried this path in the in-tree `ciris-lens-core` crate (capture →
//! seal → bound-hybrid sign → `receive_and_persist`). 0.6 deleted the crate;
//! this module restores the part an agent needs on its own node, on persist
//! v62's trace door:
//!
//! 1. [`capture`] — the partial-trace assembler (lens-core `capture/partial.rs`
//!    and `capture/event.rs`, trimmed): component events keyed by
//!    `thought_id`, a per-`(thought, event)` `attempt_index` carried inside
//!    `data`, sealed when `ACTION_RESULT` lands. The config-fallback consent
//!    gate (no consent timestamp → `consent_blocked`).
//! 2. [`seal`] — the trace JSON stamped with [`trace_schema_version`], then
//!    persist's own producer, `ciris_persist::ingest::seal_trace_row`: scrub at
//!    the trace's level with persist's scrubber, JCS of the scrubbed trace (the
//!    blob), and the `trace:complete:v1` row over that blob, signed once by the
//!    given composite key. The key must be the AGENT's: persist's door refuses
//!    any other signer kind (`trace_signer_not_agent`), and the agent never
//!    signs as the node.
//! 3. [`store`] — the row and its blob through persist's batch door
//!    (`Engine::receive_and_persist`, the `statement` + `trace_blob` event),
//!    and the local reads: the trace rows an agent signed, and a trace's blob
//!    bytes exactly as stored.
//! 4. [`legacy`] — a pure verifier for the 0.5 form (`trace_schema_version`
//!    3.0.0 / 3.1.x with a bound-hybrid signature on the trace), which persist
//!    v62's door no longer admits (`earlier_form_object`).
//!
//! A component's `data` is carried as the agent built it, with exactly 0.5's
//! two substrate touches: `attempt_index` injected, and lens-core's
//! `strip_empty` (null / "" / [] / {} members dropped). The server adds no
//! other member and filters none by level (the per-level egress rule is the
//! agent's). Beyond that, only persist's scrubber changes a trace on its way to
//! the store.

pub mod capture;
pub mod legacy;
pub mod routes;
pub mod seal;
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
    })
}
