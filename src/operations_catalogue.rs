//! **The operations catalogue** — every graded act this node offers, enumerated.
//!
//! `GET /v1/operations`, the companion to [`crate::vocabulary_surface`]. That route
//! answers *"what values may I choose?"*; this one answers *"what may I do, what
//! does it cost, and what undoes it?"*
//!
//! # Why this exists
//!
//! Adding an operation used to be a full cycle: a route here, a method in the
//! Kotlin client, a card in the moderation screen, and a hardcoded opinion — in
//! the client — about the op's tier, its required scope, and whether it could be
//! reversed. Four places, three of them downstream, and nothing failing if they
//! disagreed.
//!
//! That is the same defect this repo asked CIRISPersist#625 to fix one layer down,
//! committed here: **fifteen `OP_*` constants with no `ALL`, seven
//! `REQUIRED_SCOPE_*` with no table binding them to an op, and reversal pairs that
//! existed only in prose.** A client could not render the ladder without
//! re-deriving all three by hand.
//!
//! With this catalogue, adding an operation is adding a row. The UI renders what
//! it is told, so a new op appears with its correct tier, scope and inverse, and
//! an op whose scope changes cannot go on showing the old one.
//!
//! # What a row carries, and why each field is load-bearing
//!
//! - `route` — so the client does not build URLs from op names. `refuse_writes`
//!   posts to `/v1/admin/refuse-writes`; the underscore/hyphen split is real and
//!   has bitten before.
//! - `tier` — the ladder position. Ordered by IRREVERSIBILITY, not blast radius.
//! - `scope` — the delegation scope the caller must hold, drawn from persist's
//!   vocabulary, never spelled here.
//! - `quorum` — how many independent chains. Tier 3 needs more than one; a UI that
//!   assumed 1 would collect one signature and fail at commit.
//! - `reverses` — the op that undoes this one, or `None`. **A UI must be able to
//!   say "this is undoable by X" BEFORE the operator commits**, which is exactly
//!   when it matters and exactly when prose in a Rust doc-comment is unreachable.
//! - `reaches_substrate` — whether the act changes what the substrate accepts, as
//!   opposed to only what this node records. The two tier-4 acts and their
//!   reversals do; annotate does not. This is the difference between "we noted it"
//!   and "the door is shut", and an operator is entitled to know which they are
//!   about to perform.

use axum::{response::IntoResponse, routing::get, Json, Router};
use crate::gone::persist::federation::hard_case::admin_op;
use crate::gone::persist::federation::types::delegation_scope;
use serde_json::json;

/// `GET /v1/operations` — the graded-act ladder, enumerated.
pub const ROUTE: &str = "/v1/operations";

/// One graded act.
pub struct Operation {
    /// Stable op token — the same string the ledger records as `admin_action:{op}`.
    pub op: &'static str,
    /// The route to POST to. Not derivable from `op`: see the module docs.
    pub route: &'static str,
    /// Ladder position. `None` for the read-only preview, which is not graded.
    pub tier: Option<u8>,
    /// The delegation scope the caller must hold, from persist's vocabulary.
    pub scope: Option<&'static str>,
    /// Independent delegation chains required.
    pub quorum: usize,
    /// The op that undoes this one.
    pub reverses: Option<&'static str>,
    /// Whether the act changes what the SUBSTRATE accepts, not just what this node
    /// records.
    pub reaches_substrate: bool,
}

/// Every graded act, in ladder order.
///
/// The single source. `scope` values come from `delegation_scope`, so a scope
/// renamed upstream fails to compile HERE rather than rendering a stale option in
/// a picker.
///
/// Note `quarantine` takes `slash`, not `moderate`: the FSD ladder says tier 2 is
/// `moderate` and persist's admission door says `slash`. The substrate wins, and
/// this table states the enforced value rather than the documented one — a
/// catalogue that repeated the FSD would send operators to collect an authority
/// the gate then refuses.
pub const OPERATIONS: &[Operation] = &[
    Operation {
        op: "preview",
        route: "/v1/admin/preview",
        tier: None,
        scope: None,
        quorum: 0,
        reverses: None,
        reaches_substrate: false,
    },
    Operation {
        op: "annotate",
        route: "/v1/admin/annotate",
        tier: Some(0),
        scope: Some(delegation_scope::SCOPE_REVIEW),
        quorum: 1,
        reverses: None,
        reaches_substrate: false,
    },
    Operation {
        op: "throttle",
        route: "/v1/admin/throttle",
        tier: Some(1),
        scope: Some(delegation_scope::SCOPE_MODERATE),
        quorum: 1,
        reverses: Some("throttle_release"),
        reaches_substrate: false,
    },
    Operation {
        op: "throttle_release",
        route: "/v1/admin/un-throttle",
        tier: Some(1),
        scope: Some(delegation_scope::SCOPE_MODERATE),
        quorum: 1,
        reverses: None,
        reaches_substrate: false,
    },
    Operation {
        op: admin_op::QUARANTINE,
        route: "/v1/admin/quarantine",
        tier: Some(2),
        scope: Some(delegation_scope::SCOPE_SLASH),
        quorum: 1,
        reverses: Some(admin_op::QUARANTINE_RELEASE),
        reaches_substrate: false,
    },
    Operation {
        op: admin_op::QUARANTINE_RELEASE,
        route: "/v1/admin/un-quarantine",
        tier: Some(2),
        scope: Some(delegation_scope::SCOPE_SLASH),
        quorum: 1,
        reverses: None,
        reaches_substrate: true,
    },
    Operation {
        op: "descend",
        route: "/v1/admin/descend",
        tier: Some(3),
        scope: Some(delegation_scope::SCOPE_SLASH),
        quorum: 2,
        reverses: None,
        reaches_substrate: true,
    },
    Operation {
        op: admin_op::DE_ADMISSION,
        route: "/v1/admin/deadmit",
        tier: Some(4),
        scope: Some(delegation_scope::SCOPE_SLASH),
        quorum: 1,
        reverses: Some("re_admission"),
        reaches_substrate: true,
    },
    Operation {
        op: "re_admission",
        route: "/v1/admin/re-admit",
        tier: Some(4),
        scope: Some(delegation_scope::SCOPE_SLASH),
        quorum: 1,
        reverses: None,
        reaches_substrate: true,
    },
    Operation {
        op: "refuse_writes",
        route: "/v1/admin/refuse-writes",
        tier: Some(4),
        scope: Some(delegation_scope::SCOPE_SLASH),
        quorum: 1,
        reverses: Some("accept_writes"),
        reaches_substrate: true,
    },
    Operation {
        op: "accept_writes",
        route: "/v1/admin/accept-writes",
        tier: Some(4),
        scope: Some(delegation_scope::SCOPE_SLASH),
        quorum: 1,
        reverses: None,
        reaches_substrate: true,
    },
];

/// How a client runs an op over many subjects — **a set, as of persist v30.9.0**.
///
/// `Selection` now carries `attesting_key_ids` / `attested_key_ids`
/// (`Vec<String>`) beside the singular fields, OR-combined and pushed into the
/// query as `IN (…)` by persist's `merge_key_predicate`. One act names a
/// population.
///
/// **What this changed, and what it did not.** The safety property the ladder
/// needs is *what was previewed is what executes* — one HASH, not one SUBJECT.
/// A preview over 61 keys always yielded one hash over that row set and was
/// always equally TOCTOU-closed; the cardinality limit bought no safety and cost
/// an operator 61 decisions where they made one. So this is the removal of a
/// limitation, not a relaxation of a guarantee, and the audit trail gets BETTER:
/// one decision, one reason, one ledger entry naming the set, instead of 61 rows
/// a reader has to infer were a single act.
///
/// It is also what makes the mesh's own scale expressible. At millions of nodes
/// an act that can only name one subject cannot be performed at all, and the
/// operator's alternative — a script hammering a tier-4 door in a loop — is
/// worse than the thing the tiering exists to prevent.
///
/// Landed as CIRISPersist#627; still no application-side loop anywhere in
/// `admin_ops` (the #343 rule). A client reading this value stops batching.
pub const SELECTION_CARDINALITY: &str = "set_valued_key_predicates";

/// **The operations this build mounts**, by `op`. `GET /v1/operations` lists
/// these and no others.
///
/// [`OPERATIONS`] is the ladder as designed: the table a restored
/// `/v1/admin/*` is built to. Server 0.6 deleted `admin_ops` with the rest of
/// the 0.5 modules (CIRISServer#914), and from 0.6.0 to 0.7.3 this route went
/// on listing eleven operations whose routes answered 404. The app had to
/// refuse to draw the ladder on such a node by other means (CIRISClient#512).
/// A list of acts is a promise that each can be performed; a node promises
/// only what it serves.
///
/// An op is named here in the change that mounts its route, never before.
/// `tests/routes_897_v62.rs` holds both directions on a booted node: every
/// operation the node lists is mounted with POST, and no catalogue route that
/// is mounted goes unlisted.
pub const SERVED: &[&str] = &[];

/// The operations this build serves, in ladder order.
pub fn served() -> impl Iterator<Item = &'static Operation> {
    OPERATIONS.iter().filter(|o| SERVED.contains(&o.op))
}

async fn get_operations() -> impl IntoResponse {
    Json(json!({
        "selection_cardinality": SELECTION_CARDINALITY,
        // Every mutating call carries these, whatever the op.
        "commit_fields": ["selection", "selection_hash", "delegation_id", "reason"],
        // Only what this node mounts ([`SERVED`]): empty until `/v1/admin/*`
        // is restored (CIRISServer#1035).
        "operations": served().map(|o| json!({
            "op": o.op,
            "route": o.route,
            "tier": o.tier,
            "scope": o.scope,
            "quorum": o.quorum,
            "reverses": o.reverses,
            "reaches_substrate": o.reaches_substrate,
        })).collect::<Vec<_>>(),
    }))
}

/// The operations router. Ungated for the same reason as the vocabulary: knowing
/// an act EXISTS and what authority it needs is not itself privileged, and a UI
/// must render the ladder — including the rungs the operator cannot reach — to
/// explain why one is unavailable.
pub fn router() -> Router {
    Router::new().route(ROUTE, get(get_operations))
}


#[cfg(test)]
mod tests {
    use super::*;

    /// Every op named as served is a row of the ladder, once.
    #[test]
    fn a_served_op_is_a_row_of_the_ladder() {
        for op in SERVED {
            assert_eq!(OPERATIONS.iter().filter(|o| o.op == *op).count(), 1, "{op} is named in SERVED and is not one row of OPERATIONS");
        }
        assert_eq!(served().count(), SERVED.len(), "SERVED names an op twice");
    }

    /// A reversal the node lists is one it serves too: nobody is offered an
    /// act whose stated undo answers 404.
    #[test]
    fn a_served_op_is_undone_by_a_served_op() {
        for o in served() {
            if let Some(undo) = o.reverses {
                assert!(SERVED.contains(&undo), "{} is served and its reversal {undo} is not", o.op);
            }
        }
    }
}
