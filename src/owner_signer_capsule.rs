//! **Sign UNDER a verified owner session, without ever releasing the key**
//! (CIRISServer#342).
//!
//! # The asymmetry this closes
//!
//! The `Engine` could already *resolve* the owner (`owner_of_json`,
//! `substrate_owner`) and *sign as the node* (`local_sign_hybrid`). It could not
//! sign **as the owner**. So an agent recording a human authorization — a Wise
//! Authority approving a `requires_approval` tool call — could not put the
//! authorizing human's own signature on it.
//!
//! The faithful approximation shipped instead: the delegate signs, the record
//! names the root, and the owner is re-resolved from the federation directory at
//! verification. That is a real delegation chain. What it cannot do is show an
//! external reviewer the owner's **own** signature on a human approval, and for
//! a control whose entire purpose is "a human authorized this consequential
//! action", that is the difference an auditor asks about.
//!
//! # What is deliberately NOT done
//!
//! The owner's fed-ID is the most powerful key on the node — it signs
//! owner-bindings, delegations and age, and it re-roots ownership. This does not
//! export it, and no method here returns key material. The capsule holds an
//! `Arc<LocalSigner>` privately and offers exactly one verb: sign these bytes.
//!
//! Releasing the key to Python on demand would be strictly worse than the gap it
//! closes, which is why the requesting issue asked for a capsule rather than an
//! accessor.
//!
//! # The gate, and the part that is easy to get wrong
//!
//! Acquisition runs the SAME checks as the HTTP owner gate, including the one
//! that is not obvious:
//!
//! **A DELEGATE MAY NOT OBTAIN THIS.** `resolve_bearer` hands a `dgrant:` token
//! the owner's role AND FullAccess by design — that is what makes a delegation
//! useful — so role alone does not distinguish the owner from someone acting for
//! them. A capsule that signs *as the owner* must refuse delegated sessions, or
//! a temporary grant becomes a permanent power to author the owner's signature.
//! `caller.actor.is_some()` is the discriminator, exactly as
//! `oauth_link::require_owner` and `/v1/accord/*` use it.
//!
//! Below that gate it goes through `compose::resolve_user_signer` — the enforced
//! choke point — rather than reaching for the seed directly, so there remains
//! ONE place where the fed-ID is released and one place to audit.

use std::sync::Arc;

use crate::gone::persist::prelude::{Engine, LocalSigner};

/// Why a capsule request was refused. Typed so a caller can tell "you are not
/// the owner" from "you are acting FOR the owner" — different remedies, and
/// collapsing them would tell a delegate to go get a session they already have.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapsuleRefusal {
    /// No bearer presented.
    NotSignedIn,
    /// A live session, but not the owner's.
    NotTheOwner,
    /// A DELEGATED session. The role check passes and this still refuses.
    Delegated,
    /// The owner exists but has no minted fed-ID yet.
    NoFedIdentity,
    /// This node has no owner binding, so there is no human to sign as. Only
    /// [`OwnerSignerCapsule::for_owned_node`] can return this: a bearer session
    /// names its own owner, an unclaimed node names nobody.
    Unowned,
    /// The store could not be read.
    Unavailable(String),
}

impl std::fmt::Display for CapsuleRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotSignedIn => write!(
                f,
                "not signed in — an owner session is required to sign as the owner"
            ),
            Self::NotTheOwner => write!(
                f,
                "signed in, but not as this node's owner — signing as the owner is the \
                 owner's own act"
            ),
            Self::Delegated => write!(
                f,
                "this is a DELEGATED session. A delegate may act for the owner but may not \
                 author the owner's signature: the signature outlives the delegation, so a \
                 temporary grant would become permanent authority"
            ),
            Self::NoFedIdentity => write!(
                f,
                "no responsible-user identity minted yet — create the federation ID first"
            ),
            Self::Unowned => write!(
                f,
                "this node is not claimed, so it has no owner to sign as — a background \
                 loop's authority IS the owner binding, and there is not one yet"
            ),
            Self::Unavailable(e) => write!(f, "identity store unavailable: {e}"),
        }
    }
}

/// A signing capability scoped to the owner's fed-ID.
///
/// Holds the signer privately. There is no `Deref`, no serialization, and no
/// public accessor — the only way out through the crate boundary is a signature.
///
/// # The one in-crate exception, and its boundary
///
/// [`Self::edge_signer`] is `pub(crate)` and hands out an
/// `Arc<ciris_edge::identity::LocalSigner>` for the chat plane (CIRISServer#524).
/// Edge's chat surface takes a signer VALUE — `chat_message_attestation(&author,
/// …)` and `Signers { node, actor }` — because from v19.0.0 the row is signed by
/// its author at write and the node merely co-scrubs; there is no "hand me bytes
/// and I will sign them" seam to pass this capsule through.
///
/// What that does and does not widen:
///
/// * It confers the same AUTHORITY [`Self::sign_hybrid`] already confers — the
///   ability to produce the owner's signature over bytes this process chooses.
///   A caller that can reach `edge_signer` could reach `sign_hybrid`.
/// * It does NOT export key material. `LocalSigner` holds `Arc<dyn
///   HardwareSigner>`, whose whole contract is that the private half never
///   leaves the backend, so the module's promise — "no method here returns key
///   material" — still holds literally.
/// * It stays `pub(crate)`. The threat this capsule was built against is release
///   to Python/FFI/HTTP callers, and `pub(crate)` cannot be reached from any of
///   them. Making it `pub` would be a different decision and is not this one.
///
/// The gate is unchanged either way: a capsule only exists after
/// [`acquire`] has run the owner check, so holding one is already the
/// authorization.
pub struct OwnerSignerCapsule {
    signer: Arc<LocalSigner>,
    /// The SAME identity as `signer`, in edge's type — see the type docs.
    edge_signer: Arc<crate::gone::edge::identity::LocalSigner>,
}

/// One hybrid signature over caller-supplied canonical bytes.
#[derive(Debug, Clone)]
pub struct HybridSignature {
    pub key_id: String,
    pub classical_signature: Vec<u8>,
    pub pqc_signature: Vec<u8>,
}

impl OwnerSignerCapsule {
    /// The owner's key id — public, and the one an auditor resolves against the
    /// federation directory.
    #[must_use]
    pub fn key_id(&self) -> &str {
        self.signer.key_id()
    }

    /// The owner's signer in EDGE's type, for signing a row edge composes.
    ///
    /// `pub(crate)` on purpose — see the type docs for what this widens (the
    /// same authority `sign_hybrid` already confers) and what it does not (key
    /// material, which `HardwareSigner` never releases).
    ///
    /// Use it where edge needs the AUTHOR: `chat::chat_message_attestation`, and
    /// the `actor` half of `attestation_bind::Signers`. Everywhere else, prefer
    /// [`Self::sign_hybrid`], which keeps the bytes under the caller's control.
    pub(crate) fn edge_signer(&self) -> &Arc<crate::gone::edge::identity::LocalSigner> {
        &self.edge_signer
    }

    /// The owner's signer in PERSIST's type, for an in-crate door whose
    /// signature is `&LocalSigner` — `auth::ownership::promote_owner_binding_to_federation`,
    /// reached from `POST /v1/self/nodes/{node}/announce` (CIRISServer#678).
    ///
    /// The same boundary as [`Self::edge_signer`]: `pub(crate)`, the authority
    /// [`Self::sign_hybrid`] already confers, and no key material (the halves
    /// sit behind `HardwareSigner`). It exists so the owner-binding promote has
    /// ONE implementation, not a second one re-spelled over `sign_hybrid`.
    pub(crate) fn local_signer(&self) -> &LocalSigner {
        &self.signer
    }

    /// [`Self::local_signer`] as a shared handle (0.6: persist's drafts are
    /// signed through `crate::rooms::Writer`, which keeps one).
    pub(crate) fn local_signer_arc(&self) -> Arc<LocalSigner> {
        Arc::clone(&self.signer)
    }

    /// Sign caller-supplied bytes with the owner's hybrid identity.
    ///
    /// The caller canonicalizes. This deliberately does not canonicalize for
    /// them: a signer that reshapes its input decides what was signed, and the
    /// whole value here is that the bytes an auditor verifies are the bytes the
    /// caller meant.
    ///
    /// # Errors
    /// Propagates the signer's own failure (sealed seed unavailable, PQC half
    /// missing).
    pub async fn sign_hybrid(&self, canonical: &[u8]) -> Result<HybridSignature, String> {
    Err("owner_signer_capsule.awaits_persist: LocalSigner::sign_hybrid is not in persist 62".into())
}
}

static KEY_OPENS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static KEY_OPEN_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static LOOP_KEY_OPENS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static LOOP_KEY_OPEN_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// How many times this process has opened the owner's key FOR A REQUEST
/// ([`acquire`], the door a bearer passes, and a claim's or a first-run
/// step's open, `crate::compose::resolve_user_signer`), and the milliseconds
/// that took in all. A slow request's log line carries the change over the request
/// (owner's phone, 2026-12-21: reads took seconds and the log could not say
/// the time went to opening keys), and `GET /v1/federation/metrics` serves
/// the totals since start (`host.owner_key_opens_total`, CIRISServer#1090).
#[must_use]
pub fn key_open_totals() -> (u64, u64) {
    use std::sync::atomic::Ordering::Relaxed;
    (KEY_OPENS.load(Relaxed), KEY_OPEN_MS.load(Relaxed))
}

/// The same for the opens the node's own work makes with no caller: the mail
/// loop's pen, the add-device catch-up, the owner's root acceptance, the
/// re-wrap of self files, the owner's consent pen, the owner following a
/// split at start (CIRISServer#1090:
/// `host.loop_key_opens_total`). Split from [`key_open_totals`] so a read
/// window can be told from the loops beside it.
#[must_use]
pub fn loop_key_open_totals() -> (u64, u64) {
    use std::sync::atomic::Ordering::Relaxed;
    (LOOP_KEY_OPENS.load(Relaxed), LOOP_KEY_OPEN_MS.load(Relaxed))
}

/// Whom an open of a person's key was made for (CIRISServer#1090).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KeyOpenFor {
    /// A caller's request ([`acquire`]).
    Request,
    /// The node's own work, with no caller.
    Loop,
}

/// Counts one open of a person's key when dropped: two relaxed atomic adds,
/// no lock. Started before the open, so the time includes it.
pub(crate) struct KeyOpenTimer(std::time::Instant, KeyOpenFor);

impl KeyOpenTimer {
    /// Start timing an open. In a test-anchor build with the test delay set,
    /// the delay is slept here, inside the time counted (a CI runner's
    /// software key then costs what a phone's secure chip costs).
    pub(crate) async fn start(kind: KeyOpenFor) -> Self {
        let t = Self(std::time::Instant::now(), kind);
        #[cfg(feature = "test-anchor")]
        test_delay::sleep().await;
        t
    }
}

impl Drop for KeyOpenTimer {
    fn drop(&mut self) {
        use std::sync::atomic::Ordering::Relaxed;
        let ms = u64::try_from(self.0.elapsed().as_millis()).unwrap_or(u64::MAX);
        let (n, t) = match self.1 {
            KeyOpenFor::Request => (&KEY_OPENS, &KEY_OPEN_MS),
            KeyOpenFor::Loop => (&LOOP_KEY_OPENS, &LOOP_KEY_OPEN_MS),
        };
        n.fetch_add(1, Relaxed);
        t.fetch_add(ms, Relaxed);
    }
}

/// Say at start that the test-only key-open delay is set (test-anchor builds
/// only; a release build has nothing to say and no code for it).
pub fn note_test_hooks() {
    #[cfg(feature = "test-anchor")]
    test_delay::note();
}

/// TEST-ANCHOR BUILDS ONLY (CIRISServer#1090): a delay slept at each open of
/// a person's key, read once from the environment variable named below, so a runner
/// with software keys behaves like a phone's secure chip and a read that
/// opens a key is slow in CI as it is on hardware. The variable's name
/// appears nowhere outside this module's body (tests/key_open_totals.rs
/// checks), so a release build neither reads it nor holds code for it.
#[cfg(feature = "test-anchor")]
mod test_delay {
    use std::time::Duration;

    fn delay() -> Option<Duration> {
        static D: std::sync::OnceLock<Option<Duration>> = std::sync::OnceLock::new();
        *D.get_or_init(|| {
            std::env::var("CIRIS_TEST_KEY_OPEN_DELAY_MS")
                .ok()
                .and_then(|v| v.trim().parse::<u64>().ok())
                .filter(|ms| *ms > 0)
                .map(Duration::from_millis)
        })
    }

    pub(super) async fn sleep() {
        if let Some(d) = delay() {
            tokio::time::sleep(d).await;
        }
    }

    pub(super) fn note() {
        if let Some(d) = delay() {
            tracing::warn!(
                delay_ms = u64::try_from(d.as_millis()).unwrap_or(u64::MAX),
                "TEST BUILD: CIRIS_TEST_KEY_OPEN_DELAY_MS is set; every open of a person's key \
                 sleeps this long first (a test-anchor build only)"
            );
        }
    }
}

/// Acquire the capsule for a bearer token, or say precisely why not.
///
/// `user_key_id` / `seed_dir` are the node's configured owner-seed location —
/// the same pair `mesh_relay` and `claim-remote` pass, resolved through
/// `active_user_alias` so a renamed owner still resolves.
///
/// # Errors
/// [`CapsuleRefusal`] — never a partial success, and never a capsule for a
/// session that failed any check.
pub async fn acquire(
    engine: &Arc<Engine>,
    bearer: Option<&str>,
    user_key_id: &str,
    seed_dir: std::path::PathBuf,
) -> Result<OwnerSignerCapsule, CapsuleRefusal> {
    use crate::auth::roles::{Permission, UserRole};
    use crate::auth::session::resolve_bearer;

    let Some(token) = bearer.map(str::trim).filter(|t| !t.is_empty()) else {
        return Err(CapsuleRefusal::NotSignedIn);
    };

    let caller = match resolve_bearer(engine, token).await {
        Ok(Some(c)) => c,
        Ok(None) => return Err(CapsuleRefusal::NotSignedIn),
        Err(e) => return Err(CapsuleRefusal::Unavailable(e.to_string())),
    };

    // ORDER IS LOAD-BEARING: the delegation check comes FIRST. A `dgrant:` token
    // carries the owner's role and FullAccess, so checking the role first and
    // the actor second would pass a delegate through any reordering that later
    // dropped the second check. Refusing the actor before consulting the role
    // means the strongest condition cannot be lost by accident.
    if caller.actor.is_some() {
        return Err(CapsuleRefusal::Delegated);
    }
    if caller.role != UserRole::SystemAdmin || !caller.permissions.contains(&Permission::FullAccess)
    {
        return Err(CapsuleRefusal::NotTheOwner);
    }

    // THE ENFORCED CHOKE POINT — not a second path to the seed. `resolve_user_signer`
    // re-checks its own authorization, so this gate and that one must BOTH hold.
    let alias = crate::active_user_alias(&seed_dir, user_key_id);
    let _timed = KeyOpenTimer::start(KeyOpenFor::Request).await;
    match crate::compose::resolve_user_signers(
        engine,
        crate::compose::FedIdUse::OwnerSession,
        &alias,
        seed_dir,
    )
    .await
    {
        Ok(Some((signer, edge_signer))) => Ok(OwnerSignerCapsule {
            signer,
            edge_signer,
        }),
        Ok(None) => Err(CapsuleRefusal::NoFedIdentity),
        Err(e) => Err(CapsuleRefusal::Unavailable(e.to_string())),
    }
}

/// **The owner's pen for a background loop, authorized by the node's own owner
/// binding** (CIRISServer#622).
///
/// # Why [`acquire`] cannot serve a loop
///
/// `acquire` authorizes a *caller*: it reads a bearer, refuses a delegate, and
/// checks the session's role. A daemon has no caller, so it can only ever pass
/// `bearer: None` — and that is `NotSignedIn` on the first line. The self-room
/// drive did exactly this and every arm that authors a row AS THE OWNER (the
/// KeyPackage, the Add, the Remove) refused on every tick, forever, while the
/// one arm that signs as the NODE (Create) succeeded. A node would create its
/// self room and then never admit its own second device.
///
/// # What authorizes this instead
///
/// The node's **owner binding** — the live `delegates_to(user → node, infra:*)`
/// that a claim writes. That row is the standing statement "this human owns this
/// machine", and it is the same authority `peer::owner_consent_pen` signs
/// consent under at boot with no session either (CIRISServer#599). A loop on a
/// claimed node is acting on its owner's standing instruction; a loop on an
/// unclaimed node is acting on nobody's, and gets [`CapsuleRefusal::Unowned`].
///
/// # The check that must not be dropped
///
/// The seed under `active_user_alias` is not *assumed* to be the owner's — it is
/// verified to derive the key `owner_of` named, exactly as `owner_consent_pen`
/// does, and a mismatch is [`CapsuleRefusal::NotTheOwner`] rather than a
/// fallback to the node's own key. Signing a self-collective row as the machine
/// would put infrastructure's name on a human's content
/// (`consent-is-authored-by-the-human`, CC 3.3.6), and a room keyed to the
/// wrong principal is unreadable by the person it is for.
///
/// This still goes through `compose::resolve_user_signers`, so there remains ONE
/// place the fed-ID is released. What differs from [`acquire`] is only WHO
/// authorized the release, and both answers are written down.
///
/// # Errors
/// [`CapsuleRefusal`] — as [`acquire`], plus `Unowned`.
pub async fn for_owned_node(
    engine: &Arc<Engine>,
    node_key_id: &str,
) -> Result<OwnerSignerCapsule, CapsuleRefusal> {
    let owner = owner_of(engine, node_key_id).await?;
    let Some((seed_dir, default_alias)) = crate::node_key::held_user_seed_dir() else {
        // A bare harness engine registers no seed dir. That is not "no
        // identity" — it is "not here", and naming it that way is what stopped
        // the last two of these from reading as a product bug.
        return Err(CapsuleRefusal::Unavailable(
            "this process registered no user seed dir — compose registers one at boot; a \
             bare engine does not, so the owner's pen cannot be opened here"
                .into(),
        ));
    };
    open_owned(engine, &owner, seed_dir, &default_alias).await
}

/// [`for_owned_node`] with the seed directory named by the caller — for a
/// loop that holds its router's own seed dir (the pair-room driver), so an
/// in-process node with no process-global registration still opens ITS
/// owner's pen. Same binding check, same refusals.
///
/// # Errors
/// As [`for_owned_node`].
pub async fn for_owned_node_in(
    engine: &Arc<Engine>,
    node_key_id: &str,
    seed_dir: std::path::PathBuf,
) -> Result<OwnerSignerCapsule, CapsuleRefusal> {
    let owner = owner_of(engine, node_key_id).await?;
    let default_alias = crate::node_key::held_user_seed_dir()
        .map(|(_, a)| a)
        .unwrap_or_default();
    open_owned(engine, &owner, seed_dir, &default_alias).await
}

/// The node's owner by the kernel's owner reading
/// ([`crate::auth::ownership::node_owner`]). 0.6 rev 11: persist 62's
/// `federation::admission::owner_of` answers `Unsupported`, so every
/// caller-less pen (this module's two `for_owned_node*` doors) refused.
async fn owner_of(engine: &Arc<Engine>, node_key_id: &str) -> Result<String, CapsuleRefusal> {
    match crate::auth::ownership::node_owner(engine, node_key_id).await {
        Ok(Some(owner)) => Ok(owner),
        Ok(None) => Err(CapsuleRefusal::Unowned),
        Err(e) => Err(CapsuleRefusal::Unavailable(e)),
    }
}

async fn open_owned(
    engine: &Arc<Engine>,
    owner: &str,
    seed_dir: std::path::PathBuf,
    default_alias: &str,
) -> Result<OwnerSignerCapsule, CapsuleRefusal> {
    let alias = crate::active_user_alias(&seed_dir, default_alias);
    // Counted as the node's own: the mail loop, the add-device catch-up, the
    // root acceptance and the re-wrap open the key here, with no caller.
    let _timed = KeyOpenTimer::start(KeyOpenFor::Loop).await;
    match crate::compose::resolve_user_signers(
        engine,
        crate::compose::FedIdUse::OwnerSession,
        &alias,
        seed_dir,
    )
    .await
    {
        Ok(Some((signer, edge_signer))) if crate::peer::signer_holds(&signer, owner) => {
            Ok(OwnerSignerCapsule {
                signer,
                edge_signer,
            })
        }
        // 0.6 rev 11: the owner reading (`auth::ownership::node_owner`) names
        // the owner by the identity reference of their composite key
        // (`urn:ietf:params:oauth:ckt:sha-256:…`), not by the key's alias id,
        // so the same key is asked for by that reference too.
        Ok(Some((signer, edge_signer)))
            if crate::rooms::Writer::of(Arc::clone(&signer))
                .await
                .is_ok_and(|w| w.iss() == owner) =>
        {
            Ok(OwnerSignerCapsule {
                signer,
                edge_signer,
            })
        }
        // A FULL OCCURRENCE of the owner (CIRISServer#177): a device that joined
        // the identity holds its OWN key, which persist accepts as acting for
        // the identity (an active occurrence, `signer_acts_for`). The binding
        // check is the same question asked of the roster rather than of one key.
        Ok(Some((signer, edge_signer)))
            if crate::auth::verify::signer_acts_for(engine, signer.key_id(), owner).await =>
        {
            Ok(OwnerSignerCapsule {
                signer,
                edge_signer,
            })
        }
        Ok(Some(_)) => Err(CapsuleRefusal::NotTheOwner),
        Ok(None) => Err(CapsuleRefusal::NoFedIdentity),
        Err(e) => Err(CapsuleRefusal::Unavailable(e.to_string())),
    }
}
