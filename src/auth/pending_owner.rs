//! CIRISServer#992 — **a sign-in before the node has an owner is the owner's.**
//!
//! A person sets up a personal node by signing in on it (Google, Apple, …)
//! before the node is claimed or joined to them. That sign-in is theirs: the
//! node must not make an account for it (it used to make an Observer, which
//! then kept the provider account, so signing in again after the session
//! ended reached the Observer and every owner surface refused). Instead the
//! node keeps the provider pair, sealed, as its **pending owner sign-in**, and
//! the moment the node gets its owner (the self-claim, `POST /v1/setup/root`,
//! or the add-device join) the pair is written onto the owner's root account.
//! From then on that sign-in reaches the owner.
//!
//! Only a sign-in made on this machine is kept (loopback). The latest one
//! wins. It lives in the sealed session store, so a restart between setup and
//! the join (days, on a real install) does not lose it.
//!
//! [`repair_preclaim_account`] mends a node that already went wrong: a claimed
//! personal node whose owner account carries no provider sign-in, with exactly
//! one provider account that was made BEFORE the owner was (by the old
//! first-run sign-in). That account's pair moves to the owner and the account
//! is turned off (kept as history, never deleted).

use crate::gone::persist::prelude::Engine;
use crate::gone::persist::wa_cert::WaRole;

use super::session;
use super::store;

const PENDING_KEY: &[u8] = b"pending_owner_signin";

#[derive(serde::Serialize, serde::Deserialize)]
struct Pending {
    provider: String,
    external_id: String,
}

/// Keep `(provider, external_id)` as this node's pending owner sign-in.
pub async fn record(provider: &str, external_id: &str) {
    use ciris_persist::encrypted_kv::EncryptedKVStore as _;
    let Some(kv) = session::session_kv() else {
        tracing::warn!(%provider, "pending owner sign-in NOT kept: the sealed session store is not open");
        return;
    };
    let v = match serde_json::to_vec(&Pending { provider: provider.to_ascii_lowercase(), external_id: external_id.to_owned() }) {
        Ok(v) => v,
        Err(_) => return,
    };
    match kv.put(session::SESSION_KV_NS, PENDING_KEY, &v).await {
        Ok(()) => tracing::info!(%provider, "pending owner sign-in kept: it becomes the owner's sign-in when this node gets its owner"),
        Err(e) => tracing::warn!(%provider, error = %e, "pending owner sign-in NOT kept"),
    }
}

/// The pending pair, left in place (the claim reads it, and [`clear`]s it
/// only once its own write landed).
pub async fn peek() -> Option<(String, String)> {
    use ciris_persist::encrypted_kv::EncryptedKVStore as _;
    let kv = session::session_kv()?;
    let v = kv.get(session::SESSION_KV_NS, PENDING_KEY).await.ok()??;
    serde_json::from_slice::<Pending>(&v).ok().map(|p| (p.provider, p.external_id))
}

/// Forget the pending pair (it reached the owner).
pub async fn clear() {
    use ciris_persist::encrypted_kv::EncryptedKVStore as _;
    if let Some(kv) = session::session_kv() {
        let _ = kv.delete(session::SESSION_KV_NS, PENDING_KEY).await;
    }
}

/// Write `(provider, external_id)` onto `owner_wa_id`, turning off any other
/// live account that holds it (one provider account, one live holder).
/// Answers whether the owner now carries it.
pub async fn give_to_owner(engine: &Engine, owner_wa_id: &str, provider: &str, external_id: &str) -> bool {
    if let Ok(holders) = store::live_oauth_holders(engine, provider, external_id).await {
        for other in holders.iter().filter(|c| c.wa_id != owner_wa_id) {
            let _ = store::release_oauth_identity(engine, &other.wa_id).await;
            let _ = store::set_active(engine, &other.wa_id, false).await;
            tracing::warn!(released = %other.wa_id, owner = %owner_wa_id, %provider,
                "owner sign-in: another account held the owner's provider sign-in; it gave it up and was turned off");
        }
    }
    match store::get(engine, owner_wa_id).await {
        Ok(Some(c)) if c.oauth_provider.as_deref() == Some(provider) && c.oauth_external_id.as_deref() == Some(external_id) => true,
        Ok(Some(c)) if c.oauth_external_id.is_some() => {
            tracing::warn!(owner = %owner_wa_id, %provider, "owner sign-in: the owner already carries a different provider sign-in; this one was not written");
            false
        }
        Ok(Some(_)) => match store::bind_oauth_identity(engine, owner_wa_id, provider, external_id).await {
            Ok(b) => {
                if b {
                    tracing::info!(owner = %owner_wa_id, %provider, "owner sign-in: the provider sign-in now reaches the owner");
                }
                b
            }
            Err(e) => {
                tracing::warn!(owner = %owner_wa_id, error = %e, "owner sign-in: not written");
                false
            }
        },
        _ => false,
    }
}

/// The node just got its owner (`owner_wa_id`): a pending owner sign-in, if
/// one is kept, becomes theirs.
pub async fn apply(engine: &Engine, owner_wa_id: &str) {
    if let Some((p, e)) = peek().await {
        if give_to_owner(engine, owner_wa_id, &p, &e).await {
            clear().await;
        }
    }
}

/// Boot repair for a node the old first-run sign-in left with an Observer
/// holding the owner's provider account (see the module doc). Narrow on
/// purpose: a personal node, exactly one identity-derived owner account with
/// no provider sign-in, exactly one live `oauth-*` account carrying a pair and
/// made before the owner account.
pub async fn repair_preclaim_account(engine: &Engine) {
    if crate::deployment::is_managed() {
        return;
    }
    let Ok(roots) = store::list_by_role(engine, WaRole::Root, 8).await else { return };
    let owners: Vec<_> = roots.iter().filter(|c| c.active && c.wa_id.starts_with("wa-root-")).collect();
    let [owner] = owners.as_slice() else { return };
    if owner.oauth_external_id.is_some() {
        return;
    }
    let Ok(observers) = store::list_by_role(engine, WaRole::Observer, 256).await else { return };
    let early: Vec<_> = observers
        .iter()
        .filter(|c| c.active && c.wa_id.starts_with("oauth-") && c.oauth_provider.is_some() && c.oauth_external_id.is_some())
        .filter(|c| c.created <= owner.created)
        .collect();
    let [only] = early.as_slice() else {
        if early.len() > 1 {
            tracing::warn!(candidates = early.len(), "owner sign-in repair: more than one account was made before the owner; none was moved");
        }
        return;
    };
    let (p, e) = (only.oauth_provider.clone().unwrap_or_default(), only.oauth_external_id.clone().unwrap_or_default());
    tracing::warn!(account = %only.wa_id, owner = %owner.wa_id, provider = %p,
        "owner sign-in repair: a sign-in made before this node had its owner made an account of its own; it is the owner's, and moves to the owner now");
    give_to_owner(engine, &owner.wa_id, &p, &e).await;
}
