//! The one fabric request verifier — the `x-ciris-*` hybrid auth contract.
//!
//! Every fabric control endpoint (self-login today; federation / groups /
//! consent / erasure next) verifies through here, so the contract is unified.
//! It wraps persist's `verify_hybrid_via_directory` + [`HybridPolicy`] — the
//! same primitive + policy the lens read API uses, so the *authority* is one
//! (the federation directory + the hybrid contract), even though each crate has
//! a thin wrapper.
//!
//! It also resolves the §9 "as the user" vs "on behalf of" question: a request
//! is validly signed by the **identity itself** OR by **any admitted occurrence**
//! of it — the consenting *user* (direct, `witness_relation: self`) AND the
//! generating *agent* (delegate, `act_on_behalf`) are both valid signers
//! (§5.6.8.8 occurrence binding).

use axum::http::HeaderMap;
use crate::gone::persist::prelude::{verify_hybrid_via_directory, Engine, HybridPolicy};

/// `x-ciris-signing-key-id` — the signer's `federation_keys.key_id`.
pub const HEADER_KEY_ID: &str = "x-ciris-signing-key-id";
/// `x-ciris-signature-ed25519` — base64 Ed25519 over the request body.
pub const HEADER_ED25519: &str = "x-ciris-signature-ed25519";
/// `x-ciris-signature-ml-dsa-65` — base64 ML-DSA-65 (required under Strict).
pub const HEADER_ML_DSA_65: &str = "x-ciris-signature-ml-dsa-65";

/// A signature-verified caller.
#[derive(Debug, Clone)]
pub struct VerifiedCaller {
    /// The signing key, signature-verified against the federation directory.
    pub key_id: String,
}

/// Why a request failed to authenticate.
#[derive(Debug)]
pub enum VerifyError {
    /// A mandatory `x-ciris-*` header was absent.
    MissingHeader(&'static str),
    /// No federation directory reachable (e.g. a non-SQLite Engine).
    NoDirectory,
    /// The hybrid signature did not verify under the active policy.
    SignatureInvalid(String),
    /// 0.6 rev 17: persist 62.0.2 cannot verify a detached signature against
    /// a directory key (`edition2::composite_verify::verify_composite_via_directory`
    /// answers `Unsupported`), so no signed request is verified yet.
    AwaitsPersist,
}

/// The reason every caller answers [`VerifyError::AwaitsPersist`] with (501).
pub const AWAITS_PERSIST_REASON: &str = "auth.signed_request_awaits_persist";

/// The 501 for [`VerifyError::AwaitsPersist`].
pub fn awaits_persist() -> axum::response::Response {
    crate::auth::refusal::refuse(
        axum::http::StatusCode::NOT_IMPLEMENTED,
        "auth.signed_request_awaits_persist",
        "This device can't check signed requests yet.",
    )
}

/// Verify the `x-ciris-*` hybrid signature over `body` against the federation
/// directory. `policy` is the hard-cut gate (default callers pass
/// [`HybridPolicy::Strict`] — no classical-only path).
pub async fn verify_request(
    engine: &Engine,
    headers: &HeaderMap,
    body: &[u8],
    policy: HybridPolicy,
) -> Result<VerifiedCaller, VerifyError> {
    // The headers first: a request that carries none is refused as before.
    let _key_id = header(headers, HEADER_KEY_ID)?;
    let _ed25519 = header(headers, HEADER_ED25519)?;
    let _ = (engine, body, policy);
    Err(VerifyError::AwaitsPersist)
}

/// True if `signer` may act for `identity_key_id`: it **is** the identity, or a
/// key that is on that person's list now (CC 3.3.6.4). A key that was taken off
/// the list speaks for nobody, and so does one on two persons' lists.
///
/// Asked of the rows (`seats::person_of_key`). Until 0.7.13 this read a table of
/// its own, which no device added since 0.6 is in, and which kept a device that
/// came with a genesis bundle for good (CIRISPersist#1433).
pub async fn signer_acts_for(engine: &Engine, signer: &str, identity_key_id: &str) -> bool {
    if signer == identity_key_id {
        return true;
    }
    let directory = engine.federation_directory();
    let own = crate::rooms::own_keys();
    let reader = ciris_persist::ask::seats::Reader::of_keys(own.as_ref());
    match ciris_persist::ask::seats::person_of_key(directory.as_ref(), &signer.to_owned(), reader).await {
        Ok(person) => person.as_deref() == Some(identity_key_id),
        Err(e) => {
            // No answer is not "yes", and not silence either.
            tracing::warn!(error = %e, "whose key a signer's is could not be read; the signer is not taken for the person");
            false
        }
    }
}

/// **Does `signer` speak for the same person as `owner`?** A node's owner is a
/// person, and a person is their self-key roster, not the one key that happened to
/// sign the owner-binding: any live roster key signs as the fedID for every owner
/// act (CC 3.3.6.3). So both sides are resolved to their self and compared, at the
/// moment of asking, which is what makes removing a key from the roster take
/// effect. A key on no roster resolves to itself, so it matches only itself.
pub async fn signer_is_owner(engine: &Engine, signer: &str, owner: &str) -> bool {
    if signer == owner {
        return true;
    }
    // 0.6 (persist 62): each key's person, read now (`seats::person_of_key`;
    // `self_of_at` is retired). A key that is not exactly one person's is
    // "not one person", never itself: no match.
    let directory = engine.federation_directory();
    let (sk, ok) = (signer.to_owned(), owner.to_owned());
    let own = crate::rooms::own_keys();
    let reader = ciris_persist::ask::seats::Reader::of_keys(own.as_ref());
    let (a, b) = tokio::join!(
        ciris_persist::ask::seats::person_of_key(directory.as_ref(), &sk, reader),
        ciris_persist::ask::seats::person_of_key(directory.as_ref(), &ok, reader),
    );
    matches!((a, b), (Ok(Some(a)), Ok(Some(b))) if a == b)
}

fn header(headers: &HeaderMap, name: &'static str) -> Result<String, VerifyError> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_owned())
        .ok_or(VerifyError::MissingHeader(name))
}
