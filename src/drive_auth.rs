//! The owner guard the drive routes share — one question ("is the CALLER the
//! person who owns this node?"), asked the same way for every file route.
//!
//! # The bug this file was, and why the shape invited it
//!
//! The first cut took `headers` and threw them away (`let _ = headers;`),
//! answering only "does this node have an owner binding?" — which is true on
//! every claimed node. Writes survived it by accident, because they go on to
//! open the owner's pen through `owner_signer_capsule::acquire`, which *does*
//! read the bearer. **Reads did not**: `GET /v1/drive`, `GET /v1/files/{id}`
//! and `GET /v1/notes` authorized on the machine's state alone, so anything
//! that could reach the port could list and open the owner's files and notes
//! (found by Codex on CIRISServer#628).
//!
//! Two lessons are worth keeping in the code rather than the commit message:
//!
//! * **Taking a parameter you do not use is worse than not taking it.** The
//!   signature said "this consults the request" and the body did not; every
//!   call site read the signature.
//! * **A binding is not a session.** `require_owner_bound` answers *who owns
//!   this machine* — a fact about the node, with no caller in it. That is the
//!   right question for a background loop, whose authority IS the binding
//!   (`owner_signer_capsule::for_owned_node`), and the wrong one for an HTTP
//!   request, which has a caller and must be checked.

use axum::http::HeaderMap;

use crate::auth::roles::{Permission, UserRole};
use crate::auth::session::resolve_bearer;

pub struct DriveOwner {
    pub key_id: String,
}

/// The owner of this node **when the caller has proved they are that person**.
///
/// `None` when there is no valid owner session. Deliberately not a `Result`:
/// every caller answers a 403 with its own wording, and threading a Response
/// through here would make this module decide what a file route says.
///
/// # What is checked, and why each one
///
/// 1. a bearer is present and `resolve_bearer` accepts it — otherwise this is
///    an anonymous request;
/// 2. the session is **not delegated** (`caller.actor.is_none()`). A `dgrant:`
///    token carries the owner's role AND FullAccess by design, so role alone
///    cannot tell the owner from someone acting for them. A drive is one
///    person's view of their own reach; handing a temporary delegate the whole
///    of it — every private note, every file at every cohort — is not what a
///    delegation is for. Same discriminator `owner_signer_capsule::acquire`
///    uses, and refusing here keeps read and write symmetric;
/// 3. the session is the owner's (`SystemAdmin` + `FullAccess`);
/// 4. the node HAS an owner binding, and that owner is who the files belong to.
pub async fn owner(st: &crate::drive::DriveState, headers: &HeaderMap) -> Option<DriveOwner> {
    owner_checked(st, headers).await.ok()
}

/// Why [`owner_checked`] refused — kept apart because the two have different
/// remedies and a WRITE route names them differently (FSD
/// `ROSTER_AND_DRIVE_CRUD.md` §1 rule 1: "Delegates never author roster
/// changes or files").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnerRefusal {
    /// No bearer, an unknown bearer, not the owner's role, or an unbound node.
    NoOwnerSession,
    /// A valid session, but a DELEGATED one (`dgrant:`): someone acting for the
    /// owner. A file or note is signed into the graph as the owner's own act,
    /// and a delegation that ends cannot un-sign it.
    Delegated,
}

/// [`owner`], saying WHICH refusal. Same checks, same order.
pub async fn owner_checked(
    st: &crate::drive::DriveState,
    headers: &HeaderMap,
) -> Result<DriveOwner, OwnerRefusal> {
    owner_session(&st.engine, headers).await
}

/// [`owner_checked`] over the engine alone: the same checks in the same
/// order, for an owner-only read that has no drive state (the agent's traces,
/// `crate::traces::routes`).
pub async fn owner_session(
    engine: &ciris_persist::Engine,
    headers: &HeaderMap,
) -> Result<DriveOwner, OwnerRefusal> {
    use OwnerRefusal::NoOwnerSession as No;
    let token = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .ok_or(No)?;
    let caller = resolve_bearer(engine, token)
        .await
        .ok()
        .flatten()
        .ok_or(No)?;
    if caller.actor.is_some() {
        return Err(OwnerRefusal::Delegated);
    }
    if caller.role != UserRole::SystemAdmin || !caller.permissions.contains(&Permission::FullAccess)
    {
        return Err(No);
    }
    // THE WIRE NODE, NOT THE ENGINE'S ACTOR KEY (Codex, CIRISServer#628). On the
    // supported actor/node split (CC 3.4.7.3 Clause A, `FSD/ACTOR_NODE_KEY_SPLIT.md`)
    // compose moves the owner binding onto `node_resolution.node_key_id` and
    // registers it as the process's wire identity, while
    // `engine.local_derived_key_id()` keeps returning the ACTOR key. Looking the
    // binding up by the actor key finds nothing there, so every file, drive and
    // notes route would answer `drive.owner_session_required` to the real owner
    // — a total outage of this plane on exactly the embedded topology the agent
    // runs, and one no single-identity test can see.
    let node = match crate::node_key::wire_identity() {
        Some(w) => w.to_owned(),
        None => engine.local_derived_key_id().await.map_err(|_| No)?,
    };
    let bound = crate::auth::gate::require_owner_bound(engine, &node)
        .await
        .map_err(|()| No)?;
    Ok(DriveOwner { key_id: bound })
}
