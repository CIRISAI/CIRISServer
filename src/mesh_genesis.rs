//! **The trust root, from this node's side**: which roots its genesis lineage
//! carries, which of them its owner accepts (`trust:accepts`, signed with the
//! owner's pen), withdrawing that acceptance, and the signed rows a peer reads
//! about this node ([`allegiance_facts`]).
//!
//! The genesis itself is persist's: it imports the baked bundle when the engine
//! opens, and the ceremony that signs one is `tools/genesis-ceremony`. The 0.5
//! bundle this module used to build and install is gone with it.

use crate::attestation_reads::AllAttestations as _;
use crate::gone::persist::federation::types::attestation_type;
use crate::gone::persist::federation::SignedKeyRecord;

/// A trust-root read or write that did not land.
#[derive(Debug)]
pub enum GenesisError {
    Directory(String),
}

impl std::fmt::Display for GenesisError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Directory(e) => write!(f, "directory: {e}"),
        }
    }
}

impl std::error::Error for GenesisError {}

/// **Enumerate** the scopes a record confers.
///
/// A client cannot render what a node can do by probing: a 404 cannot distinguish
/// *not implemented* from *not permitted for this caller* from *wrong path*, so it
/// hides features an operator merely lacks a role for (CIRISServer#499). Absence
/// has to be a positive statement, and that needs the list.
///
/// It reads three surfaces: the `registration_envelope["roles"]`, the
/// `identity_type` set and `capability_roles`, because a conferred capability
/// may sit in any of them.
///
/// # What counts as a scope
///
/// A NAMESPACED token (`infra:serve`, `registry:lookup`). The `identity_type` cell
/// is a set that also carries identity types — `canonical,node` — and those are
/// what a node IS, not what it may do. Reporting `node` as a capability would
/// invite a client to gate a feature on an identity.
///
/// This is the **conferred** half only. A locally-detected capability (free disk
/// enabling the lens store) is a different authority and must not be laundered
/// through the same list — conferring is the trust root's act, detecting is the
/// node's own.
///
/// Returned sorted and deduplicated so the wire form is stable across calls.
#[must_use]
pub fn conferred_scopes(rec: &SignedKeyRecord) -> Vec<String> {
    fn is_scope(t: &str) -> bool {
        t.contains(':') && !t.is_empty()
    }

    let mut out: Vec<String> = Vec::new();

    if let Some(a) = rec
        .record
        .registration_envelope
        .get("roles")
        .and_then(|v| v.as_array())
    {
        out.extend(
            a.iter()
                .filter_map(|r| r.as_str())
                .filter(|t| is_scope(t))
                .map(ToOwned::to_owned),
        );
    }
    out.extend(
        rec.record
            .identity_type
            .split(',')
            .map(str::trim)
            .filter(|t| is_scope(t))
            .map(ToOwned::to_owned),
    );
    out.extend(
        rec.record
            .capability_roles
            .iter()
            .filter(|t| is_scope(t))
            .cloned(),
    );

    out.sort();
    out.dedup();
    out
}

/// **The OWNER's acceptance** of every root in force on this node: one
/// `trust:accepts:v1` edge per root lineage (`sub` = the lineage's
/// `family_key_id`), naming the newest bundle in force as its attached head,
/// placed at `self` and signed with the owner's own key (CC 3.2: a node's
/// reader counts its owner's acceptance edges; the node's own are read only
/// while the owner has signed none).
///
/// Idempotent: a root the owner already holds a live edge for is skipped.
/// Each write is read back by the reader's own read before it is reported.
///
/// **A withdrawal stands** (CIRISServer#1079). A root the owner has EVER
/// signed an acceptance of, and no longer holds live, was un-trusted by the
/// owner (`DELETE /v1/trust-root/{root}`); it is not written back. This is the
/// start-up rule ([`accept_roots_as_owner_here`]), and it now holds on every
/// path that writes for the owner: a claim, a repeat claim, an owner upgrade.
/// See [`withdrawals_that_stand`] for whose withdrawals count.
///
/// Returns the roots newly accepted this call.
pub async fn accept_trust_roots_as_owner(
    engine: &crate::gone::persist::prelude::Engine,
    owner_signer: &crate::gone::persist::prelude::LocalSigner,
    owner_key_id: &str,
) -> Result<Vec<String>, GenesisError> {
    use ciris_persist::ask::accord_root::live_acceptances;

    // Persist 62: the 0.5 attestation write is retired. The acceptance is an
    // edition-2 `trust:accepts:v1` edge, drafted by `produce::accept_root`,
    // signed by the owner's own key and put through the statement door
    // ([`write_owner_acceptance`]).
    let pen = pen_of(owner_signer).await?;
    let dir = engine.federation_directory();
    let mut held = live_acceptances(dir.as_ref(), &pen.iss)
        .await
        .map_err(|e| GenesisError::Directory(format!("read the owner's acceptances: {e}")))?;
    // A live acceptance under the owner's identity counts as held when the
    // pen is another key of theirs (CIRISServer#1079): no second edge.
    if !owner_key_id.is_empty() && owner_key_id != pen.iss {
        held.extend(
            live_acceptances(dir.as_ref(), owner_key_id)
                .await
                .map_err(|e| GenesisError::Directory(format!("read the owner's acceptances: {e}")))?,
        );
    }
    let withdrawn = withdrawals_that_stand(engine, &pen.iss, owner_key_id).await?;
    let mut newly = Vec::new();
    for (root, tip) in roots_in_force(engine).await? {
        // One live edge per lineage: a later bundle of the lineage (an amend,
        // a re-seat, a recovery) needs no new edge.
        if held.iter().any(|a| a.root == root) {
            tracing::debug!(owner = %pen.iss, root = %root, "owner already accepts this root");
            continue;
        }
        // CIRISServer#1079: withdrawn by the owner (or, before the owner
        // signed any, by this node's own key). Only the owner's explicit act
        // accepts it again; nothing done on their behalf does.
        if withdrawn.contains(&root) {
            tracing::info!(
                owner = %pen.iss, root = %root,
                "owner root acceptance: this root's acceptance was WITHDRAWN and is not written back \
                 (the node does not count it until the owner accepts it again)"
            );
            continue;
        }
        write_owner_acceptance(engine, owner_signer, &pen, &root, &tip).await?;
        tracing::info!(
            owner = %pen.iss,
            owner_key_id = %owner_key_id,
            trust_root = %root,
            bundle = %hex::encode(tip),
            "trust root ACCEPTED BY THE OWNER — a trust:accepts:v1 edge naming the bundle in \
             force, signed by the owner's key. Withdraw it to un-trust."
        );
        newly.push(root);
    }
    if !newly.is_empty() {
        crate::mesh_runtime::wake_store().await;
    }
    Ok(newly)
}

/// One owner acceptance of `root` naming `tip`: persist drafts the
/// `trust:accepts:v1` edge (`produce::accept_root`, placed at `self`), the
/// owner's key signs it, the door takes it, and it is read back by the
/// reader's own read (a row the door kept and the reader does not count is
/// not an acceptance).
async fn write_owner_acceptance(
    engine: &crate::gone::persist::prelude::Engine,
    owner_signer: &crate::gone::persist::prelude::LocalSigner,
    pen: &ciris_persist::ask::produce::Pen,
    root: &str,
    tip: &ciris_verify_core::edition2::Digest32,
) -> Result<(), GenesisError> {
    use ciris_persist::ask::accord_root::live_acceptances;
    use ciris_persist::ask::produce::{accept_root, BindingScope};
    let draft = accept_root(pen, root, Some(tip), &[], now_ms(), &BindingScope::SelfScope)
        .map_err(|e| GenesisError::Directory(format!("draft the owner's acceptance of {root}: {e}")))?;
    let statement = sign_with(owner_signer, &draft).await?;
    engine.put_edition2_statement(&statement, None).await.map_err(|e| {
        GenesisError::Directory(format!(
            "the owner's acceptance of {root} was refused at this node's door: {e}"
        ))
    })?;
    let landed = live_acceptances(engine.federation_directory().as_ref(), &pen.iss)
        .await
        .map_err(|e| GenesisError::Directory(format!("read back the owner's acceptance of {root}: {e}")))?
        .iter()
        .any(|a| a.root == root);
    if !landed {
        return Err(GenesisError::Directory(format!(
            "the owner's acceptance of {root} was put and is not held live"
        )));
    }
    Ok(())
}

/// Why the owner's explicit acceptance of a root was refused
/// ([`accept_trust_root_by_owner`]).
#[derive(Debug)]
pub enum AcceptRefusal {
    /// This node holds no bundle of that root.
    NotHeld,
    /// The node holds it, but it is not in force here (a successor or another
    /// root's first bundle the holders have not yet made Valid for this node,
    /// or a bundle that is not a tip in force).
    NotInForce,
    /// No owner binding: there is no owner to accept for.
    Unowned,
    /// The owner's pen does not open on this node.
    PenUnavailable(String),
    /// A read or the write failed.
    Directory(String),
}

impl std::fmt::Display for AcceptRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotHeld => f.write_str("this node holds no bundle of that trust root"),
            Self::NotInForce => f.write_str("this node holds that trust root's bundle, and it is not in force here"),
            Self::Unowned => f.write_str("this node has no owner to accept for"),
            Self::PenUnavailable(e) => write!(f, "the owner's pen does not open on this node: {e}"),
            Self::Directory(e) => write!(f, "directory: {e}"),
        }
    }
}

impl From<GenesisError> for AcceptRefusal {
    fn from(e: GenesisError) -> Self {
        match e {
            GenesisError::Directory(d) => Self::Directory(d),
        }
    }
}

/// **The owner accepts a trust root again, by their own act**
/// (CIRISServer#1079; `POST /v1/trust-root/{root_key_id}/accept`). The
/// inverse of [`withdraw_trust_acceptance`], with the same gate and the same
/// signer: the owner's pen, opened for this request on a node it opens on
/// ([`crate::owner_signer_capsule::for_owned_node`]). Since a withdrawal is
/// never undone on the owner's behalf ([`withdrawals_that_stand`]), this is
/// the one way to trust the root again short of a reset.
///
/// `Ok(true)`: an acceptance was written; `Ok(false)`: the owner already
/// holds a live one (nothing to do, as a second withdrawal answers `false`).
///
/// # Errors
/// [`AcceptRefusal`].
pub async fn accept_trust_root_by_owner(
    engine: &std::sync::Arc<crate::gone::persist::prelude::Engine>,
    root: &str,
) -> Result<bool, AcceptRefusal> {
    // In force first: a root the node does not hold is refused before any pen
    // is opened.
    root_tip_in_force(engine, root).await?;
    let node = crate::node_key::this_node_id(engine)
        .await
        .map_err(|e| AcceptRefusal::Directory(format!("resolve node identity: {e}")))?;
    let capsule = match crate::owner_signer_capsule::for_owned_node(engine, &node).await {
        Ok(c) => c,
        Err(crate::owner_signer_capsule::CapsuleRefusal::Unowned) => return Err(AcceptRefusal::Unowned),
        Err(e) => return Err(AcceptRefusal::PenUnavailable(e.to_string())),
    };
    accept_trust_root_with_pen(engine, capsule.local_signer(), root).await
}

/// [`accept_trust_root_by_owner`] with the owner's pen already open (the
/// caller has opened it as the node's owner's; the route does so through
/// the capsule). Writes one acceptance of `root` naming its tip in force.
///
/// # Errors
/// [`AcceptRefusal`].
pub async fn accept_trust_root_with_pen(
    engine: &crate::gone::persist::prelude::Engine,
    owner_signer: &crate::gone::persist::prelude::LocalSigner,
    root: &str,
) -> Result<bool, AcceptRefusal> {
    let tip = root_tip_in_force(engine, root).await?;
    let pen = pen_of(owner_signer).await?;
    if owner_accepts_root(engine, &pen.iss, root).await? {
        return Ok(false);
    }
    write_owner_acceptance(engine, owner_signer, &pen, root, &tip).await?;
    crate::mesh_runtime::wake_store().await;
    tracing::warn!(
        owner = %pen.iss, trust_root = %root, bundle = %hex::encode(tip),
        "TRUST ROOT ACCEPTED BY THE OWNER'S OWN ACT — a trust:accepts:v1 edge naming the bundle in \
         force, signed by the owner's key. Withdraw it to un-trust."
    );
    Ok(true)
}

/// The tip in force of the lineage `root` names, or why there is none: a
/// bundle this node holds that is not in force (`NotInForce`, named by its
/// lineage or its object id), or nothing held (`NotHeld`).
async fn root_tip_in_force(
    engine: &crate::gone::persist::prelude::Engine,
    root: &str,
) -> Result<ciris_verify_core::edition2::Digest32, AcceptRefusal> {
    if let Some((_, tip)) = roots_in_force(engine).await?.into_iter().find(|(r, _)| r == root) {
        return Ok(tip);
    }
    let g = engine
        .genesis_in_force()
        .await
        .map_err(|e| AcceptRefusal::Directory(format!("read the genesis held: {e}")))?;
    let named = |id: &ciris_verify_core::edition2::Digest32| hex::encode(id).eq_ignore_ascii_case(root);
    if g.valid.iter().any(|b| b.family_key_id == root || named(&b.object_id))
        || g.other_roots.iter().any(named)
    {
        return Err(AcceptRefusal::NotInForce);
    }
    Err(AcceptRefusal::NotHeld)
}

/// **The roots whose acceptance must not be written for the owner**
/// (CIRISServer#1079): the roots an acceptance was signed for and since
/// withdrawn, by any key whose withdrawal is the owner's word here.
///
/// - The owner's pen (`pen_iss`) and the owner's identity (`owner_key_id`):
///   a root either signed an acceptance of and neither holds live. The
///   owner's LATEST act decides: a withdrawal retires the edge it names, so
///   an acceptance written again after it (`POST
///   /v1/trust-root/{root}/accept`) is live and the root reads accepted. The
///   read is keyed on the author key (persist
///   `accord_root::acceptances_signed`), so an upgrade that changes the key
///   the owner signs with would read a withdrawal made under the earlier key
///   as "never"; both keys are read so it carries over.
/// - This node's own keys (the wire identity and the engine's key), for a
///   root no owner key ever signed an acceptance of: one they signed and
///   hold none live. Before an owner signs any acceptance the node's reader
///   counts the node's own edges (CC 3.2), so a root withdrawn then
///   (`DELETE /v1/trust-root/{root}` on an unowned or legacy-owned node) was
///   un-trusted, and a first claim or an owner upgrade must not trust it
///   again on the owner's behalf. A node key that holds a live acceptance
///   withdrew nothing; once the owner has signed for a root, the owner's
///   own acts decide it.
///
/// A held row that cannot be presented yet may be such an edge: persist
/// answers `Waiting` and this is an error, never "none" (reading it as none
/// would write the root back).
pub(crate) async fn withdrawals_that_stand(
    engine: &crate::gone::persist::prelude::Engine,
    pen_iss: &str,
    owner_key_id: &str,
) -> Result<std::collections::BTreeSet<String>, GenesisError> {
    use ciris_persist::ask::accord_root::acceptances_signed;
    let dir = engine.federation_directory();
    let mut out = std::collections::BTreeSet::new();
    let mut owner_keys = vec![pen_iss.to_owned()];
    if !owner_key_id.is_empty() && owner_key_id != pen_iss {
        owner_keys.push(owner_key_id.to_owned());
    }
    let mut owner_signed = Vec::new();
    for author in &owner_keys {
        owner_signed.extend(
            acceptances_signed(dir.as_ref(), author)
                .await
                .map_err(|e| GenesisError::Directory(format!("read {author}'s acceptances, live or withdrawn: {e}")))?,
        );
    }
    for a in &owner_signed {
        if !owner_signed.iter().any(|b| b.root == a.root && !b.withdrawn) {
            out.insert(a.root.clone());
        }
    }
    let mut node_keys: Vec<String> = Vec::new();
    if let Ok(n) = crate::node_key::this_node_id(engine).await {
        node_keys.push(n);
    }
    if let Ok(k) = engine.local_derived_key_id().await {
        if !node_keys.contains(&k) {
            node_keys.push(k);
        }
    }
    for author in node_keys.iter().filter(|k| !owner_keys.contains(k)) {
        let signed = acceptances_signed(dir.as_ref(), author)
            .await
            .map_err(|e| GenesisError::Directory(format!("read this node's acceptances ({author}): {e}")))?;
        for a in &signed {
            if a.withdrawn
                && !signed.iter().any(|b| b.root == a.root && !b.withdrawn)
                && !owner_signed.iter().any(|b| b.root == a.root)
            {
                out.insert(a.root.clone());
            }
        }
    }
    Ok(out)
}

/// The roots in force here that `owner` does not accept because an
/// acceptance was withdrawn ([`withdrawals_that_stand`]), for a claim's or an
/// owner upgrade's answer (CIRISServer#1079): the node does not count such a
/// root until the owner accepts it again, an explicit act, and the person
/// who just claimed should be told so rather than find it out later.
///
/// # Errors
/// As [`withdrawals_that_stand`]; the genesis in force or the owner's live
/// acceptances cannot be read.
pub async fn roots_the_owner_withdrew(
    engine: &crate::gone::persist::prelude::Engine,
    owner: &str,
) -> Result<Vec<String>, GenesisError> {
    let withdrawn = withdrawals_that_stand(engine, owner, owner).await?;
    let mut out = Vec::new();
    for (root, _) in roots_in_force(engine).await? {
        if withdrawn.contains(&root) && !owner_accepts_root(engine, owner, &root).await? {
            out.push(root);
        }
    }
    Ok(out)
}

/// **The roots this node accepts**: the lineage name (`family_key_id`) of each
/// genesis bundle in force here. Persist imports the baked genesis at open and
/// a node reads at it; an imported root is in force once its bundle is held
/// Valid. Read for the owner's acceptance written with the pen in hand
/// ([`accept_trust_roots_as_owner`]) and for the request a node files when the
/// pen is not here (`crate::owner_requests`).
pub(crate) async fn roots_this_node_accepts(
    engine: &crate::gone::persist::prelude::Engine,
) -> Result<Vec<String>, GenesisError> {
    Ok(roots_in_force(engine).await?.into_iter().map(|(root, _)| root).collect())
}

/// Each root in force with the object id of its newest tip (what an
/// acceptance names as `attached_head_digest`, as persist's own
/// `Engine::accept_root` picks it).
pub(crate) async fn roots_in_force(
    engine: &crate::gone::persist::prelude::Engine,
) -> Result<Vec<(String, ciris_verify_core::edition2::Digest32)>, GenesisError> {
    let tips = ciris_persist::federation::edition2::genesis::bundles_in_force(
        engine.federation_directory().as_ref(),
    )
    .await
    .map_err(|e| GenesisError::Directory(format!("read the genesis in force: {e}")))?;
    let mut newest: std::collections::BTreeMap<String, (u64, ciris_verify_core::edition2::Digest32)> =
        std::collections::BTreeMap::new();
    for t in tips {
        match newest.get(&t.family_key_id) {
            Some((at, _)) if *at >= t.asserted_at => {}
            _ => {
                newest.insert(t.family_key_id.clone(), (t.asserted_at, t.object_id));
            }
        }
    }
    Ok(newest.into_iter().map(|(root, (_, tip))| (root, tip)).collect())
}

/// Does `owner` hold a live acceptance of `root`, by the read persist's node
/// reader counts?
pub(crate) async fn owner_accepts_root(
    engine: &crate::gone::persist::prelude::Engine,
    owner: &str,
    root: &str,
) -> Result<bool, GenesisError> {
    Ok(ciris_persist::ask::accord_root::live_acceptances(
        engine.federation_directory().as_ref(),
        owner,
    )
    .await
    .map_err(|e| GenesisError::Directory(format!("read {owner}'s acceptances: {e}")))?
    .iter()
    .any(|a| a.root == root))
}

/// Has `owner` EVER signed an acceptance of `root`, live or since withdrawn?
/// Read over the trust family's held rows. Persist's own scan
/// (`ask::accord_root::edges_scan`) computes the same fact and does not
/// export it. Persist 62.11 adds `accord_root::ever_accepted`; this is
/// replaced by that read at the 62.11 adopt. Keyed on the author key, as
/// persist's is: an edge signed under an earlier key of the owner does not
/// show under a rotated one.
pub(crate) async fn owner_ever_accepted_root(
    engine: &crate::gone::persist::prelude::Engine,
    owner: &str,
    root: &str,
) -> Result<bool, GenesisError> {
    use ciris_persist::ask::rows::{self, Loaded};
    const ACCEPTS: &str = "trust:accepts:v1";
    let dir = engine.federation_directory();
    let family = ciris_persist::federation::edition2::emit::family_of_dimension(ACCEPTS)
        .ok_or_else(|| GenesisError::Directory(format!("no family for {ACCEPTS}")))?;
    let ids = rows::rows_by_family(dir.as_ref(), &family)
        .await
        .map_err(|e| GenesisError::Directory(format!("read the trust family's rows: {e}")))?;
    let mut found = false;
    let mut waiting = 0usize;
    for id in ids {
        let loaded = rows::load_row(dir.as_ref(), &id)
            .await
            .map_err(|e| GenesisError::Directory(format!("load a trust row: {e}")))?;
        match loaded {
            Loaded::Row(row) => {
                let is_edge = row
                    .payload
                    .as_ref()
                    .and_then(|p| p.get_text("dimension"))
                    .and_then(ciris_verify_core::cde::Value::as_text)
                    == Some(ACCEPTS);
                if is_edge && row.sub == root && row.author.as_deref() == Some(owner) {
                    found = true;
                }
            }
            // A held row that cannot be presented yet may be the owner's
            // edge. Reading it as "never" would write a second edge and
            // re-trust a root the owner un-trusted, so this is no answer
            // (persist's scan waits the same way: `RootError::Waiting`).
            Loaded::Absent | Loaded::NotPresentable { .. } => waiting += 1,
            // An unproven statement is no one's edge; a signed object is no row.
            _ => {}
        }
    }
    if found {
        return Ok(true);
    }
    if waiting > 0 {
        return Err(GenesisError::Directory(format!(
            "{waiting} row(s) of the trust family are held and not presentable yet; \
             whether {owner} ever accepted {root} is not known until they are"
        )));
    }
    Ok(false)
}

/// **At boot and after a local claim**: the owner's acceptance of each root
/// in force, when one is missing and the owner's pen opens on this node. A
/// node claimed before this write existed has none; this writes it once.
/// Logged, never fatal. The pen is opened only when an acceptance is missing.
pub async fn accept_roots_as_owner_here(
    engine: &std::sync::Arc<crate::gone::persist::prelude::Engine>,
) {
    let node = match crate::node_key::this_node_id(engine).await {
        Ok(n) => n,
        Err(e) => {
            tracing::warn!(error = %e, "owner root acceptance: this node's id could not be read — skipped");
            return;
        }
    };
    let dir = engine.federation_directory();
    let owner = match crate::auth::ownership::owner_of(dir.as_ref(), &node).await {
        Ok(Some(o)) => o,
        Ok(None) => return,
        Err(e) => {
            tracing::warn!(error = %e, "owner root acceptance: the owner reading failed — skipped");
            return;
        }
    };
    let roots = match roots_in_force(engine).await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e, "owner root acceptance: the genesis in force could not be read — skipped");
            return;
        }
    };
    // Only a root the owner has NEVER signed an acceptance of. An owner who
    // withdrew theirs un-trusted the root; a boot must not write it back.
    let mut missing = Vec::new();
    for (root, _) in &roots {
        match owner_ever_accepted_root(engine, &owner, root).await {
            Ok(true) => {}
            Ok(false) => missing.push(root.clone()),
            Err(e) => {
                tracing::warn!(error = %e, root = %root, "owner root acceptance: the owner's edges could not be read — skipped");
                return;
            }
        }
    }
    if missing.is_empty() {
        tracing::debug!(owner = %owner, "owner root acceptance: the owner has signed one (live or withdrawn) for every root in force");
        return;
    }
    let capsule = match crate::owner_signer_capsule::for_owned_node(engine, &node).await {
        Ok(c) => c,
        Err(e) => {
            tracing::info!(
                owner = %owner, roots = ?missing, refusal = ?e,
                "owner root acceptance: missing, and the owner's pen does not open on this node — \
                 it is written on a node of the owner's that holds the pen"
            );
            return;
        }
    };
    match accept_trust_roots_as_owner(engine, capsule.local_signer(), capsule.key_id()).await {
        Ok(newly) => tracing::info!(owner = %owner, roots = ?newly, "owner root acceptance: written with the owner's pen on this node"),
        Err(e) => tracing::warn!(
            owner = %owner, roots = ?missing, error = %e,
            "owner root acceptance FAILED (non-fatal; the next boot retries)"
        ),
    }
}

/// The pen of a composite signer: its key's thumbprint and identity reference.
async fn pen_of(
    signer: &crate::gone::persist::prelude::LocalSigner,
) -> Result<ciris_persist::ask::produce::Pen, GenesisError> {
    let key = ciris_persist::federation::edition2::produce::composite_public_key(signer)
        .await
        .map_err(|e| GenesisError::Directory(format!("the signer's composite key: {e}")))?;
    let kid = ciris_verify_core::edition2::thumbprint(&key);
    Ok(ciris_persist::ask::produce::Pen {
        kid,
        iss: ciris_verify_core::edition2::identity_ref(&kid),
    })
}

/// Sign a draft into a statement with `signer`.
async fn sign_with(
    signer: &crate::gone::persist::prelude::LocalSigner,
    draft: &ciris_persist::federation::edition2::emit::Draft,
) -> Result<Vec<u8>, GenesisError> {
    let sig = signer
        .sign_composite(&draft.sig_structure)
        .await
        .map_err(|e| GenesisError::Directory(format!("sign: {e}")))?;
    Ok(draft.assemble(sig))
}

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0)
}

/// **A node's allegiance facts** — the signed rows a peer's Rooted walk reads
/// about THIS node (CIRISEdge#659 §5.3), carried by the node itself
/// (CIRISServer#632, CIRISEdge#671):
///
/// * `key_records` — this node's own key records and its owner's (the peer must
///   hold the signers before it can admit anything they signed);
/// * `rows` — every live FEDERATION-tier `delegates_to` authored by one of those
///   identities whose `attested_key_id` is one of them or a root they accept:
///   the owner-binding(s) `owner → node`, the node's `node → R` and the
///   owner's `owner → R` acceptances. Nothing this node holds ABOUT OTHERS.
///
/// "Recognition can be shipped; acceptance can only be signed" — these are all
/// signed, all self-published, and a receiver verifies each at persist's
/// admission doors. Handing them over the read API is the first-contact design
/// (the node CARRIES its owner's rows), and it exists because edge v30.3.0's
/// consent send-set gate withholds them from any peer the node has not
/// consented to (CIRISEdge#671) — production's canonical consents to nobody.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct AllegianceFacts {
    #[serde(default)]
    pub key_records: Vec<crate::gone::persist::federation::SignedKeyRecord>,
    #[serde(default)]
    pub rows: Vec<crate::gone::persist::federation::SignedAttestation>,
}

/// Caps on what a node will SERVE and what it will ADOPT — a node has a handful
/// of identities and a handful of roots; anything larger is not allegiance.
pub const ALLEGIANCE_MAX_KEY_RECORDS: usize = 8;
pub const ALLEGIANCE_MAX_ROWS: usize = 32;

/// Assemble this node's [`AllegianceFacts`] from its own directory.
pub async fn allegiance_facts(
    engine: &crate::gone::persist::prelude::Engine,
) -> Result<AllegianceFacts, GenesisError> {
    use crate::gone::persist::federation::types::attestation_tier;

    let engine_key = engine
        .local_derived_key_id()
        .await
        .map_err(|e| GenesisError::Directory(format!("resolve node identity: {e}")))?;
    let dir = engine.federation_directory();
    // The identities: every key this node IS, plus its owner (if claimed).
    let mut identities: Vec<String> = crate::peer::own_keys_of_this_node(&engine_key);
    for k in identities.clone() {
        if let Ok(Some(owner)) =
            crate::auth::ownership::owner_of(dir.as_ref(), &k).await
        {
            if !identities.contains(&owner) {
                identities.push(owner);
            }
        }
    }
    // The roots any of them accepts.
    let mut roots: Vec<String> = Vec::new();
    for k in &identities {
        if let Ok(accepted) =
            ciris_persist::ask::accord_root::live_acceptances(dir.as_ref(), k).await
        {
            for a in accepted {
                if !roots.contains(&a.root) {
                    roots.push(a.root);
                }
            }
        }
    }
    let mut facts = AllegianceFacts::default();
    for k in &identities {
        if facts.key_records.len() >= ALLEGIANCE_MAX_KEY_RECORDS {
            break;
        }
        if let Ok(Some(rec)) = dir.lookup_public_key(k).await {
            facts
                .key_records
                .push(crate::gone::persist::federation::SignedKeyRecord { record: rec });
        }
    }
    for k in &identities {
        let rows = dir
            .attestations_by_all(k)
            .await
            .map_err(|e| GenesisError::Directory(format!("list_attestations_by({k}): {e}")))?;
        for a in rows {
            if facts.rows.len() >= ALLEGIANCE_MAX_ROWS {
                break;
            }
            let names_us_or_a_root =
                identities.contains(&a.attested_key_id) || roots.contains(&a.attested_key_id);
            // Federation TIER is the walk's own filter (`counts_in_capability_walk`);
            // a federation-tier row is by construction a replicating one.
            if a.attestation_type == attestation_type::DELEGATES_TO
                && a.tier == attestation_tier::FEDERATION
                && names_us_or_a_root
            {
                facts
                    .rows
                    .push(crate::gone::persist::federation::SignedAttestation { attestation: a });
            }
        }
    }
    Ok(facts)
}

/// **UN-TRUST** — withdraw this node's `trust:accepts` edge for `root`
/// (CIRISServer#400).
///
/// The inverse of [`accept_trust_roots_as_owner`], and deliberately the ONLY
/// thing it undoes. The root's records are signed history and stay: this node's opinion of
/// them is not a reason to forget they exist. Afterwards the root is KNOWN and not
/// TRUSTED.
///
/// # This is the nuclear local act, and it is supposed to be
///
/// The cascade: withdraw the row → `trust_root_valid` false → the walk returns `None` → the serve gate withholds
/// → agent capabilities gate off → manifests stop. Every one of those is
/// emergent; none is special-cased. That is what keeps un-trust EXPRESSIBLE
/// rather than a special power, and it is why this withdraws a row instead of
/// setting a flag.
///
/// Emits a `withdraws` rather than deleting: the acceptance was a signed,
/// federation-visible claim, so retracting it is also a signed claim. A silent
/// row deletion would leave peers holding an acceptance this node no longer makes.
///
/// Returns `false` when there was nothing to withdraw (no live acceptance) —
/// distinct from an error, because "already un-trusted" is a success.
pub async fn withdraw_trust_acceptance(
    engine: &std::sync::Arc<crate::gone::persist::prelude::Engine>,
    root: &str,
) -> Result<bool, GenesisError> {
    use ciris_persist::ask::accord_root::live_acceptances;
    use ciris_persist::ask::produce::accept_root_withdraw;

    // Persist 62: each live `trust:accepts:v1` edge is retired by a `withdraws`
    // its own author signs (`produce::accept_root_withdraw`). Every key held
    // on this node withdraws its own: the owner's (the edge the node's reader
    // counts), the node key's on a split home, and the engine's.
    let dir = engine.federation_directory();
    let node = crate::node_key::this_node_id(engine)
        .await
        .map_err(|e| GenesisError::Directory(format!("resolve node identity: {e}")))?;
    let capsule = crate::owner_signer_capsule::for_owned_node(engine, &node).await.ok();
    let node_signer = crate::node_key::held_node_signer();
    let mut hands: Vec<(&str, &crate::gone::persist::prelude::LocalSigner)> = Vec::new();
    if let Some(c) = capsule.as_ref() {
        hands.push(("owner", c.local_signer()));
    }
    if let Some(n) = node_signer.as_deref() {
        hands.push(("node", n));
    }
    match engine.composite_signer("trust_root_withdraw") {
        Ok(s) => hands.push(("engine", s)),
        Err(e) => tracing::warn!(error = %e, "trust acceptance: the engine's own key cannot sign here"),
    }

    let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut withdrawn: Vec<(String, String)> = Vec::new();
    for (who, signer) in hands {
        let pen = pen_of(signer).await?;
        if !seen.insert(pen.iss.clone()) {
            continue;
        }
        let live = live_acceptances(dir.as_ref(), &pen.iss)
            .await
            .map_err(|e| GenesisError::Directory(format!("read the {who} key's acceptances: {e}")))?;
        let mut any = false;
        for a in live.iter().filter(|a| a.root == root) {
            let draft = accept_root_withdraw(&pen, &a.statement, now_ms()).map_err(|e| {
                GenesisError::Directory(format!("draft the {who} key's withdrawal: {e}"))
            })?;
            let statement = sign_with(signer, &draft).await?;
            engine
                .put_edition2_statement(&statement, None)
                .await
                .map_err(|e| {
                    GenesisError::Directory(format!(
                        "the {who} key's withdrawal was refused at this node's door: {e}"
                    ))
                })?;
            withdrawn.push((who.to_owned(), a.row_id.hex()));
            any = true;
        }
        // Read it back: the edge must no longer be live.
        if any
            && live_acceptances(dir.as_ref(), &pen.iss)
                .await
                .map_err(|e| {
                    GenesisError::Directory(format!("read back the {who} key's acceptances: {e}"))
                })?
                .iter()
                .any(|a| a.root == root)
        {
            return Err(GenesisError::Directory(format!(
                "the {who} key's withdrawal of {root} was put and its acceptance is still live"
            )));
        }
    }

    // The node's reader counts its OWNER's edges. An owner's live acceptance
    // that no pen here can withdraw leaves the root trusted: say so.
    if let Ok(Some(owner)) = crate::auth::ownership::owner_of(dir.as_ref(), &node).await {
        if !seen.contains(&owner) && owner_accepts_root(engine, &owner, root).await? {
            return Err(GenesisError::Directory(format!(
                "the owner's acceptance of {root} is live and the owner's pen does not open on \
                 this node; withdraw it on a node of the owner's that holds the pen"
            )));
        }
    }

    if withdrawn.is_empty() {
        tracing::info!(
            root = %root,
            "no live trust:accepts edge for this root — nothing to withdraw (already un-trusted)"
        );
        return Ok(false);
    }
    crate::mesh_runtime::wake_store().await;
    tracing::warn!(
        trust_root = %root, withdrawn = ?withdrawn,
        "TRUST ROOT UN-TRUSTED — acceptance withdrawn by every key held here that signed one."
    );
    Ok(true)
}

/// **The operator-facing "this node has no trust root" banner** (CIRISServer#400).
///
/// Printed at boot when [`Engine::genesis_posture`] is not entrenched. Says the
/// two things an operator can DO — import a portable root, or create one by
/// running a ceremony — because "stage 1 FAILED" told them neither.
///
/// A node without a root is not broken. It runs, it reports, and it can host its
/// own genesis ceremony; every root-requiring gate refuses until it is rooted.
/// Absence of a root is not absence of a rule.
///
/// Raw stderr as well as tracing, for the same reason the claim-PIN banner is:
/// on the embedded topology the file sink can be dark at compose, and this is
/// the one message that explains why the node is serving nothing.
pub fn announce_no_trust_root(detail: &str) {
    tracing::warn!(
        "\n\
         ╔══════════════════════════════════════════════════════════════════════╗\n\
         ║  NO TRUST ROOT CONFIGURED — import one, or create one.               ║\n\
         ║                                                                      ║\n\
         ║  This node runs and reports, but every root-requiring gate refuses   ║\n\
         ║  and no trace:* row is served until it is rooted.                     ║\n\
         ║                                                                      ║\n\
         ║  IMPORT  a portable trust root you already hold:                     ║\n\
         ║          POST /v1/trust-root/import                                  ║\n\
         ║  CREATE  a new one by running the genesis ceremony:                  ║\n\
         ║          the Accord card → Found accord (2-of-3 holders)             ║\n\
         ║  LIST    what is installed:  GET    /v1/trust-root                   ║\n\
         ║  DELETE  an installed root:  DELETE /v1/trust-root/{{key_id}}          ║\n\
         ╚══════════════════════════════════════════════════════════════════════╝\n\
         posture: {detail}"
    );
    eprintln!("[ciris-server] NO TRUST ROOT CONFIGURED — import or create one ({detail})");
}

/// **Stage 1** — install the BAKED trust root and accept it. Called at boot.
///
/// The full happy-path stage 1 (`FSD/GENESIS_TO_SCORE.md`): a node ships with the
/// baked bundle, installs its records, and accepts its root. After this
/// `trust_root_valid` holds and the serve gate can resolve.
///
/// A bundle with no charter is a clean, LOUD skip rather than an error: persist
/// ships a bundle-shaped seed that is empty until a ceremony fills it, and a node
/// booting against an unminted mesh is a legitimate state — it simply cannot serve
/// traces yet, and should say so once at boot rather than fail 200 frames later.
pub async fn install_baked_trust_root(
    engine: &std::sync::Arc<crate::gone::persist::prelude::Engine>,
) -> Result<(), GenesisError> {
    // 0.6: persist v62 imports the baked genesis itself at open
    // (`Engine::with_signer` → `import_baked_genesis_at_boot`), through its
    // import door. The server installs nothing.
    let _ = engine;
    tracing::info!("0.6: baked genesis is imported by persist at open (Engine::with_signer)");
    Ok(())
}
