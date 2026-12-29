//! **The environment**: what the outside world answers about a place, on
//! demand, from open sources (CIRISServer#1162, work items 1 to 3).
//!
//! The app asks over the routes below, the assistant over
//! `ciris_server.environment_read` / `environment_refresh`; both get the same
//! JSON from the one [`Environment`] of the process.
//!
//! ## Routes (`crate::auth::operator_gate::require_operator`, as the memory reads)
//!
//! - `GET /v1/environment/{tool}?area=<H3 cell>` or `?name=<town>&limit=<n>`:
//!   what is held. **It never asks the outside world.**
//! - `POST /v1/environment/{tool}/refresh`, the same members as JSON: asks the
//!   source, unless what is held is still fresh.
//! - `GET /v1/environment/free-tools`: the tools, in the assistant's shape
//!   (`{id, default_on, asks, sends}`).
//! - `GET /v1/environment/sources`: each source, whether it is on, its terms,
//!   and how often it was asked today.
//!
//! `{tool}` is `places`, `weather`, `alerts` or `earthquakes`. The answer's
//! shape is [`service::Environment::answer`]'s.
//!
//! ## The rules, and where each is kept
//!
//! - **Areas, never points.** [`area::Area`] is the only place type. A source
//!   is handed the centre of the coarsened cell and never the cell that was
//!   asked for ([`source::Source::path`]).
//! - **Once.** One outside request for identical concurrent asks, none while
//!   an answer is fresh, a new capture only for a new digest ([`service`]).
//! - **Held, not signed.** The Constitution's row is `observation:result:http`
//!   (CC 3.1.9.4). The store has no producer for it, so [`host::Host::sign`]
//!   answers [`capture::Unsigned::NoProducer`] and every answer says so. No
//!   other family stands in for it: a signed row is permanent at every peer.
//! - **Outside text is untrusted.** A reading holds outside prose only as
//!   `{"untrusted_text": …}` ([`source::untrusted`]).
//!
//! ## Settings (the node's signed configuration, `/v1/config`)
//!
//! `environment.<source>.on` (a boolean), `environment.<source>.address` (an
//! `https://` address) and `environment.<source>.keep_secs` (the least time an
//! answer counts as fresh, never less than its own headers say). A setting that cannot be read asks nobody.
//!
//! ## Adding a source
//!
//! One file under `sources/` and its line in [`sources::all`].
//!
//! Not here yet (#1162, items 4 to 7): sharing a capture, asking the mesh
//! first, serving one on, credit.

pub mod area;
pub mod capture;
pub mod host;
mod http;
pub mod node;
pub mod routes;
pub mod service;
pub mod source;
pub mod sources;

#[cfg(test)]
mod tests;

pub use node::current;
pub use service::Environment;

/// The word in `features` of `GET /v1/federation/conformance` that says this
/// node answers the routes above. An app reads it, never a version.
pub const FEATURE: &str = "environment:read";
