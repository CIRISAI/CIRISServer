//! **Is the caller this node's owner?** The one gate the self-device,
//! session-claim and occurrence routes ask, and the node key they act as.
//!
//! Public for a module that runs in this process (an `Adapter` with routes of its
//! own, CIRISServer#1105): it asks the same gate instead of keeping a second copy
//! of the rule.

use axum::http::HeaderMap;

use crate::auth::roles::{Permission, UserRole};
use crate::auth::session::resolve_bearer;
use crate::gone::persist::prelude::Engine;

/// Why the owner gate refused. Each surface renders these under its OWN ids, so
/// the gate decides only WHAT is true and never how a refusal is worded.
#[derive(Debug)]
pub enum GateRefusal {
    /// No bearer, or a bearer that does not resolve.
    NoSession,
    /// A live session that is not the owner's (role / permissions).
    NotOwner,
    /// A delegated session (`dgrant:`), which carries the owner's role by design.
    Delegated,
    /// This node has no owner binding: there is no human to act as.
    Unowned,
    /// The session or directory store failed.
    Store(String),
}

/// The caller, proved to be this node's owner.
pub struct OwnerCaller {
    /// The owner's federation identity key — the family member key.
    pub owner_key_id: String,
    /// This node's key (the wire identity on a split install).
    pub node_key_id: String,
    /// The bearer, re-presented to `owner_signer_capsule::acquire`.
    pub bearer: String,
}

/// **Is the caller this node's owner?** One question for every family and
/// self-device route, asked the way `drive_auth::owner` asks it (bearer →
/// not delegated → SystemAdmin+FullAccess → the WIRE node's owner binding).
///
/// `admit_delegate` is `true` for reads only: a delegation is bounded by its
/// own lifetime, so reading under it is fine; writing is not, because the row
/// would be signed with the owner's key and outlive it.
///
/// # Errors
/// [`GateRefusal`]: why the caller is not taken for the owner.
pub async fn owner_caller(
    engine: &Engine,
    headers: &HeaderMap,
    admit_delegate: bool,
) -> Result<OwnerCaller, GateRefusal> {
    let token = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .ok_or(GateRefusal::NoSession)?;
    let caller = match resolve_bearer(engine, token).await {
        Ok(Some(c)) => c,
        Ok(None) => return Err(GateRefusal::NoSession),
        Err(e) => return Err(GateRefusal::Store(format!("{e:#}"))),
    };
    // Delegation FIRST: a `dgrant:` token carries the owner's role and
    // FullAccess, so checking the role first would pass it (same order as
    // `owner_signer_capsule::acquire`).
    if caller.actor.is_some() && !admit_delegate {
        return Err(GateRefusal::Delegated);
    }
    if caller.role != UserRole::SystemAdmin || !caller.permissions.contains(&Permission::FullAccess)
    {
        return Err(GateRefusal::NotOwner);
    }
    let node_key_id = this_node_key(engine).await.map_err(GateRefusal::Store)?;
    let owner_key_id = crate::auth::gate::require_owner_bound(engine, &node_key_id)
        .await
        .map_err(|()| GateRefusal::Unowned)?;
    Ok(OwnerCaller {
        owner_key_id,
        node_key_id,
        bearer: token.to_owned(),
    })
}

/// THIS node's key: the wire identity when boot split one off (the owner
/// binding lives there, CC 3.4.7.3), else the engine's derived id.
pub(crate) async fn this_node_key(engine: &Engine) -> Result<String, String> {
    match crate::node_key::wire_identity() {
        Some(w) => Ok(w.to_owned()),
        None => engine
            .local_derived_key_id()
            .await
            .map_err(|e| format!("derive this node's key id: {e}")),
    }
}
