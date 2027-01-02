//! **Contacts + user chat** — the owner-facing surface over the substrate that
//! was already there.
//!
//! Nothing here is a new plane. Every object this module writes is a CEG object
//! persist already types, and every read is a persist reader:
//!
//! | route | the CEG object it moves | the persist primitive |
//! |---|---|---|
//! | `GET /v1/contacts` | `consent:replication:v1` grants, revocation-folded | [`crate::peer::live_consent_grants`] → `list_live_consent_grants_by` |
//! | `POST /v1/contacts` | 0.6 rev 18: the dial hint of each node a CIRIS-V4 node or user code names | persist 62 `FederationDirectory::put_dial_hints` |
//! | `POST /v1/chat` | a 2-member [`Community`] | `Engine::put_community_self_signed` |
//! | `POST /v1/chat/{id}/messages` | a `chat:message:v1` `scores` attestation | `attestation_upsert_local` + `attestation_promote(community)` |
//! | `GET /v1/chat/{id}/messages` | the same rows, read back | `active_community_members` + `list_attestations_by` |
//!
//! **`POST /v1/chat` at edge v38.0.0 / persist v52.0.0** (CIRISPersist#955):
//! the 2-member record above is gone — a founding record seats only its
//! signers. The route now opens the room as edge does (`chat::open_pair_room`:
//! founded by the caller alone, the peer PROPOSED as `founder`), or, when the
//! peer opened it first and their invitation is held here, ACCEPTS it
//! (`chat::accept_pair_proposal`); the opener's node widens on the
//! acceptance. The answer gains `state` (`open` / `invited` / `accepted` /
//! `awaiting_invitation`) and `proposal_id`; `member_key_ids` is the active
//! roster. Residual, as edge names it for its harness: two people opening the
//! SAME pair before either's record reaches the other author two different
//! records under one id (a `Conflict` on replication); edge's harness avoids it
//! by letting only `PairRole::Creator` open, and a person-driven route cannot
//! wait for the other side, so it is named here rather than prevented.
//! **Corrected the same cut, from the native chat ladder:** the residual was
//! not rare — both people open the chat at once as a matter of course, and
//! the two records then withheld each other (CIRISEdge#758's group-record
//! gate). So the route follows edge's rule after all: only the creator founds;
//! the joiner answers `awaiting_invitation` until the creator's invitation is
//! held, then accepts it — the request kept on disk (`crate::pair_intents`),
//! so a restart in between does not forget it.
//!
//! # Why a contact IS a replication-consent grant
//!
//! The client's `ContactsScreen` already renders `GET /v1/federation/peers`
//! (`LocalPeerState`), so the *display* substrate was never in question. The
//! question was what "add" writes. A contact is not an annotation and not a
//! table: it is the statement *"this node consents to replicate to that key"* —
//! which is exactly `consent:replication:v1`, and exactly the edge that makes a
//! chat message actually reach the other side. So `POST /v1/contacts` ENSURES that
//! grant covers `chat:` — emitting it, or widening a narrower standing one by
//! superseding it (PR #464 P1: an already-peered key holds a
//! `capacity:`/`trace:`-only grant, and a plain emit was a silent no-op against
//! it).
//!
//! And a CONTACT is specifically a peer whose live grant covers `chat:` — not
//! every consent peer. Both read sites (`GET /v1/contacts` and the guard on
//! `POST /v1/chat`) check the prefix, because an ordinarily-federated peer is
//! someone this node replicates to and CANNOT message: offering them as a
//! contact opens a room whose messages never leave. The fold that decides
//! liveness is persist's (`list_live_consent_grants_by`), so un-contacting stays
//! the ordinary CEG withdraw of the grant row, with no second code path.
//!
//! # Every route names a capability verb
//!
//! `resolve_bearer` hands a `dgrant:` token the owner's role AND `FullAccess`
//! together with the delegate's action constraints, so a role-only gate accepts
//! an announce-only delegate. The constraints are only enforced where a route
//! NAMES its verb — a route with no verb is a route with no enforcement — so all
//! five name one: `ChatRead` (both reads), `Peer` (add contact — it emits the
//! same object `POST /v1/federation/peering` does), `ChatCreate` (open a room),
//! and `ChatAuthor` (send), which is on the server never-list.
//!
//! The rows are then projected through [`crate::federation_peers::peer_projection`]
//! — the SAME `LocalPeerState` shape the contacts screen already binds to — so a
//! contact renders with the identical card, plus the contact-only fields.
//!
//! # Why a chat is a community, and where its name comes from
//!
//! `cohort_scope: community` is persist's visibility tier for exactly this: a
//! cohort-filtered audience that is neither `self` (invisible) nor `federation`
//! (public). The cohort itself is a [`Community`] row, and both sides must land
//! on the SAME one without talking first — so the id is DERIVED, not minted:
//!
//! ```text
//! chat:pair:v1:<sha256(lo ‖ "\n" ‖ hi)>      lo,hi = the two key_ids, sorted
//! ```
//!
//! Persist ships no such convention (checked: no pair/dyad derivation anywhere in
//! `federation/`), so this module owns it — [`pair_community_key_id`] — and both
//! ends compute it from public inputs alone. `founded_at` is derived too (the
//! later `valid_from` of the two member key records) rather than read from a
//! clock, so the two nodes author byte-identical roster content; only the
//! authority signature differs, because each node signs as itself.
//!
//! # The three substrate rules that shaped the message row
//!
//! These are persist's, verified against its gates rather than assumed:
//!
//! 1. **A community is not an admissible attested subject.**
//!    `check_attested_subject_admission` accepts a registered `federation_keys`
//!    row or a constitutional FAMILY — and nothing else. So `attested_key_id`
//!    CANNOT be the `community_key_id`; the community binding rides the ENVELOPE
//!    (`community_id`), exactly as `safety::moderation` already does.
//! 2. **A community-scoped row may name no party but its own producer.**
//!    `check_promotion_cohort_standing` refuses a `family`/`community` promotion
//!    unless `attested_key_id == attesting_key_id` and every `subject_key_ids`
//!    entry is the producer. So "both members hold revocation rights" is not
//!    expressible on this row — persist refuses it as
//!    `CohortStandingRefusal::NamedSubject`. The author alone withdraws/recants
//!    their own message, which is the CEG rule anyway.
//! 3. **`cohort_scope` is a closed 7-value vocabulary**, not a cohort id. The
//!    row is placed at the `community` TIER; which community is envelope data.
//!
//! # The read gate is the substrate's, not ours
//!
//! [`CallerScope::admits`] is persist's own §4.3 predicate. The caller's
//! admission set is built by `build_caller_admission` — resolved from the
//! directory (occurrence → identity → ACTIVE communities, revocations folded),
//! never caller-asserted (AV-44). `GET /v1/chat/{id}/messages` asks it one
//! question — `admits(community, <community_id>)` — and a non-member is refused
//! even when they are this node's own owner. Authority over the node is not
//! membership in a cohort, and that is the whole point of the tier.

use crate::attestation_reads::AllAttestations as _;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use crate::gone::persist::federation::precedence;
use crate::gone::persist::federation::types::{attestation_type, cohort_scope, Attestation};
use crate::gone::persist::prelude::{CallerScope, Engine};

use crate::auth::refusal::refuse;
use crate::auth::roles::{Permission, UserRole};
use crate::auth::session::{resolve_bearer, SessionCaller};
use crate::rooms::asked::{page, split, Asked, Wanted, WhoMayAsk, NEWEST};

// ─── Vocabulary ─────────────────────────────────────────────────────────────

// ── THE CHAT VOCABULARY IS EDGE'S, RE-EXPORTED (CIRISServer#524) ────────────
//
// Every one of these was spelled here as a `const` of its own, and the copies
// drifted exactly where a copy always drifts — at the member nobody re-reads.
// Edge says `community_key_id`; this file said `community_id`. The two agreed
// for as long as nothing compared them, and the moment edge v19.0.0 added a
// per-recipient CC 5.2 audience gate the rows stopped being served: the wire
// had two names for one field and only one of them was edge's.
//
// It survived our own tests because `is_message_for` asks persist's
// `admission::envelope_cohort_target`, and BOTH spellings are in
// `COHORT_TARGET_ENVELOPE_FIELDS` — so the reader resolved either while the
// writer emitted the wrong one. A gate that accepts both names cannot tell you
// that you are writing the wrong one.
//
// `pub use`, not re-declaration: a rename in edge is now a compile error here
// instead of a silent divergence on the wire.
pub use crate::gone::edge::chat::{
    pair_community_key_id, CHAT_ATTESTATION_PREFIX, CHAT_MESSAGE_DIMENSION, FIELD_COMMUNITY_ID,
    FIELD_CONTENT_TYPE, FIELD_ON_BEHALF_OF, PAIR_COMMUNITY_PREFIX,
};



// ─── State + refusal helpers ────────────────────────────────────────────────

#[derive(Clone)]
pub(crate) struct ChatState {
    pub(crate) engine: Arc<Engine>,
    /// The node's owner-seed location: what [`crate::owner_signer_capsule`]
    /// needs to re-open the person's pen under a live owner session. A room
    /// row is signed by the PERSON (or the person's room key), never the node.
    pub(crate) user_seed_dir: std::path::PathBuf,
    /// THIS NODE's edge signer (contacts' consent rows; not a room signer).
    pub(crate) node_signer: Arc<crate::gone::edge::identity::LocalSigner>,
    /// 0.6 rev 6: the room verbs (persist's producers, edge's room keys and
    /// mailbox).
    pub(crate) rooms: crate::rooms::RoomsHost,
    /// 0.7.7: the lists asked for now, each worked out once for all who ask
    /// (`crate::shared_read`).
    pub(crate) answers: Arc<crate::shared_read::SharedAnswers>,
}

impl ChatState {
    /// Answer the list `route` (of `of`, where it is one room's) with what
    /// `compute` answers, worked out once for everybody who asks the same with
    /// the same rights at the same time. The caller's right was checked.
    pub(crate) async fn list_once<C, F>(&self, owner: &Owner, route: &'static str, of: &str, compute: C) -> Response
    where
        C: FnOnce(ChatState, Owner) -> F + Send + 'static,
        F: std::future::Future<Output = Response> + Send + 'static,
    {
        let question = crate::shared_read::Question::by(owner, route, of);
        let (st, who) = (self.clone(), owner.clone());
        self.answers.answer(&self.engine, question, move || compute(st, who)).await
    }
}

/// Advance this room's MLS handshake as far as the rows on disk allow, and
/// return the conversation key once it is complete.
///
/// `Ok(None)` is NOT a failure: it means the counterpart's handshake row has not
/// replicated yet. That is the self-resolving stall in edge's ladder vocabulary
/// — the caller should say "not keyed yet" and let the mesh converge, never
/// retry in a loop and never alarm a person.
///
/// Deliberately driven off the DIRECTORY rather than a wait: these run inside an
/// HTTP request, and blocking one on mesh convergence turns a chat send into a
/// timeout. Edge's `sync_and_await` is the right tool for a background driver
/// and the wrong one here.
/// ── WHAT AN ENTRY IS, ON TWO AXES ───────────────────────────────────────────
///
/// Chat rooms and agent conversations are ONE client surface, so they are one
/// schema. The temptation is a single flat `role` — `self | other_human |
/// my_agent | other_agent | system | error` — and it does not survive contact
/// with a channel that has more than two people in it, because it fuses two
/// independent questions:
///
///   * **What kind of entry is this?** Someone spoke, or the room narrated, or
///     something failed. Viewer-independent — the same for every member.
///   * **Who wrote it, and what are they to ME?** Viewer-DEPENDENT: the same row
///     is "my agent" to its owner and "someone's agent" to everyone else, and
///     these rows are CEG objects replicated verbatim to every member.
///
/// Fusing them means `other_human` collapses fifty distinct people into one
/// label — the client still needs the author key to draw a name — and it gives
/// two names to one row depending on who is looking, in a transcript that is
/// byte-identical for all of them.
///
/// This is the split Matrix makes (`sender` + event `type`/`msgtype`, with "is it
/// me" computed client-side) and the one the `system|user|assistant` role triple
/// does not — that triple is fine for one person talking to one model and has no
/// way to say WHICH user or WHICH agent, which is exactly what a channel needs.
///
/// So: [`EntryKind`] answers the first, `author` + `author_kind` the second, and
/// `relation` is the derived viewer-relative convenience, marked as such.
///
/// | asked for | this schema |
/// |---|---|
/// | self | `kind=message`, `relation=self` |
/// | other human | `kind=message`, `author_kind=person`, `relation=other` |
/// | my agent | `kind=message`, `author_kind=agent`, `relation=own_agent` |
/// | other agent | `kind=message`, `author_kind=agent`, `relation=other` |
/// | system | `kind=system` + a `message_id` naming WHICH note |
/// | error | `kind=error` + a `message_id` naming WHICH failure |
///
/// The last two carry a `message_id` rather than being bare categories, because
/// "system" is not a thing a user can read — "Request to join chat sent" is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    /// A participant said something.
    Message,
    /// The room narrating itself: handshake progress, membership changes.
    System,
    /// A failure the user has to see, in the place it happened.
    Error,
}

impl EntryKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Message => "message",
            Self::System => "system",
            Self::Error => "error",
        }
    }
}





/// **Name a contact's nodes to edge as direct-link peers, or withdraw them**
/// (edge v43.4.0 `allow_direct_contact`). A MUTUAL contact's node is accepted
/// and proposed for a direct link like a room peer's — only after the request
/// is accepted (steward ruling 2026-10-31: "After contact is accepted"; the
/// request itself crosses relayed). The set is edge's, in memory: the
/// pair-room driver re-seeds it once per process from the mutual contacts on
/// file, and the accept / first-mutual transitions name their nodes here. `extra_nodes` are nodes known before the
/// person's owner-binding lands (a v3 code's).
async fn direct_contact(
    st: &ChatState,
    person: &str,
    extra_nodes: &[String],
    allow: bool,
    why: &'static str,
) {
    tracing::debug!("contacts.direct_contact_awaits_edge: edge 47 has no allow_direct_contact");
}





/// The owner-authority context every route here runs under: WHICH node, and
/// WHICH human is responsible for it. The owner's key is the chat identity —
/// messages are authored by the person, not by the box.
#[derive(Clone)]
pub(crate) struct Owner {
    /// This node's #247 DERIVED federation key_id.
    pub(crate) node_key_id: String,
    /// The responsible party's federation identity key (the fedID) —
    /// `auth::gate::require_owner_bound`'s return, not a caller-supplied value.
    pub(crate) key_id: String,
    /// The verified session. Carried because the OWNER-vs-DELEGATE distinction
    /// is invisible in the role (`resolve_bearer` hands a `dgrant:` token the
    /// owner's role AND `FullAccess` by design), so only `caller.actor` can tell
    /// them apart — and one route here may not be exercised by a delegate at
    /// all. See [`CapabilityVerb::ChatAuthor`].
    pub(crate) caller: SessionCaller,
}

/// Owner-authority gate for this surface: a `SYSTEM_ADMIN` session on an
/// owner-BOUND node, resolving the responsible party's key. The predicate is the
/// same one `federation_peers::require_owner_session` +
/// `auth::gate::require_owner_bound` apply to the peer sideband writes; the
/// difference is that every refusal here carries a typed `reason_id`
/// (history: CIRISServer#389), because this surface is one a client localizes.
pub(crate) async fn require_owner(st: &ChatState, headers: &HeaderMap) -> Result<Owner, Response> {
    let token = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::trim);
    let Some(token) = token else {
        return Err(refuse(
            StatusCode::UNAUTHORIZED,
            "auth.owner_gate.missing_bearer",
            "You are not signed in. Sign in as this device's owner, then try again.",
        ));
    };
    let caller = match resolve_bearer(&st.engine, token).await {
        Ok(Some(caller))
            if caller.role == UserRole::SystemAdmin
                && caller.permissions.contains(&Permission::FullAccess) =>
        {
            caller
        }
        Ok(Some(_)) => {
            return Err(refuse(
                StatusCode::FORBIDDEN,
                "auth.owner_gate.not_owner",
                "You are signed in, but not as this device's owner. This act needs the owner account (full access).",
            ))
        }
        Ok(None) => {
            return Err(refuse(
                StatusCode::UNAUTHORIZED,
                "auth.owner_gate.invalid_session",
                "Your session is no longer valid. Sign in again to continue.",
            ))
        }
        Err(e) => {
            return Err(refuse(
                StatusCode::SERVICE_UNAVAILABLE,
                "auth.owner_gate.store_unavailable",
                format!("session store: {e}"),
            ))
        }
    };
    // THIS NODE: the wire identity when boot split one off (the engine then
    // signs as the ACTOR, and the owner-binding and the consent topology both
    // sit on the node key — CC 3.4.7.3, CIRISServer#563); otherwise the
    // engine's own derived id, never a label.
    let node_key_id = match crate::node_key::wire_identity() {
        Some(wire) => wire.to_owned(),
        None => crate::self_identity::resolve(&st.engine, "contacts_chat")
            .await
            .map_err(|e| {
                refuse(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "auth.owner_gate.no_self_identity",
                    format!("{} ({e})", crate::self_identity::MESSAGE_TEXT),
                )
            })?,
    };
    // The serve-only floor (CC 3.2 / CC 1.13.5): an owner-UNBOUND node has no
    // responsible party, so it has no chat identity to author as either.
    let key_id = crate::auth::gate::require_owner_bound(&st.engine, &node_key_id)
        .await
        .map_err(|()| {
            refuse(
                StatusCode::FORBIDDEN,
                "auth.owner_gate.node_unowned",
                "This device has no owner yet, so contacts and chat are not available. Claim it first.",
            )
        })?;
    Ok(Owner {
        node_key_id,
        key_id,
        caller,
    })
}

/// Render a delegation refusal in THIS surface's `{error, reason_id}` shape.
///
/// The RULE is single-sourced in [`crate::auth::gate::authorize_delegated`] —
/// this only chooses how to say it. `auth::gate::deny_response` emits the
/// `delegation_denied` envelope `admin_ops` and the peering routes use; this
/// surface's contract is `{error, reason_id}` and clients bind localization keys
/// against it (see `auth::refusal`'s own note that the two are deliberately
/// different contracts). Two renderings of one rule, never two rules.
pub(crate) fn require_verb(
    owner: &Owner,
    verb: crate::auth::gate::CapabilityVerb,
    reason_id: &'static str,
) -> Option<Response> {
    crate::auth::gate::authorize_delegated(&owner.caller, verb)
        .err()
        .map(|deny| refuse(StatusCode::FORBIDDEN, reason_id, deny.detail))
}


/// The bearer token on a request, if any — the one spelling, so the capsule
/// and the owner gate never read two different headers.
pub(crate) fn bearer_of(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::trim)
}

// ─── The pair room ──────────────────────────────────────────────────────────
//
// The id itself is `chat::pair_community_key_id`, re-exported above. The note
// that used to live here explained a derivation this file no longer owns; edge
// states it, and both ends of a room now read the same sentence.

// ─── GET /v1/contacts ───────────────────────────────────────────────────────

/// `GET /v1/contacts` → `{ "contacts": [Contact…], "total": N }`.
///
/// A `Contact` is a `LocalPeerState` (the shape the client's contacts screen
/// already binds) with four contact-only members added:
/// `contact: true`, `chat_community_id`, `chat_started`, `occurrence_key_ids`.
/// **This node's contacts, as PERSONS** — the people its owner's live
/// chat-covering consent grants name, resolved through edge's contact resolver,
/// with each person's grant receipt (CIRISServer#616). One rule for "who is
/// already my contact", shared by `GET /v1/contacts` and the incoming-request
/// reader, so the two can never disagree about who still awaits an answer.
/// **Widen every existing contact's grant to the current contact prefixes**
/// (0.5.246: the room moderation rows, `content_class:` and `reconsideration:`;
/// 0.5.247: `takedown_notice:`).
/// A contact's grant is otherwise re-checked only when the contact is added or
/// first resolves, so a node upgraded from 0.5.245 would keep its contacts on
/// the old five families and its rooms' appeals would still never cross.
/// `ensure_contact_consent_covers` is a no-op on a grant that already covers
/// them. Returns how many grants were re-signed wider.
///
/// # Errors
/// The node has no owner yet, or the contact set could not be read.
pub async fn widen_contact_grants(engine: &Engine, node_key_id: &str) -> Result<usize, String> {
    let dir = engine.federation_directory();
    let Some(owner) = crate::auth::ownership::owner_of(dir.as_ref(), node_key_id)
        .await
        .map_err(|e| format!("owner_of: {e:#}"))?
    else {
        return Err("this node has no owner yet".to_owned());
    };
    let (contacts, _) = contact_persons(engine, &owner, node_key_id).await?;
    let prefixes = crate::peer::contact_attestation_prefixes();
    let mut widened = 0;
    for contact in &contacts {
        match crate::peer::ensure_contact_consent_covers(engine, node_key_id, contact, &prefixes)
            .await
        {
            Ok((coverage, _)) if coverage.freshly_emitted => widened += 1,
            Ok(_) => {}
            Err(e) => tracing::warn!(
                contact = %contact,
                error = %format!("{e:#}"),
                "contacts: could not widen this contact's grant — retried next boot"
            ),
        }
    }
    Ok(widened)
}

pub(crate) async fn contact_persons(
    engine: &Engine,
    owner_key_id: &str,
    node_key_id: &str,
) -> Result<(Vec<String>, HashMap<String, serde_json::Value>), String> {
    Err("contacts.awaits_persist: the 0.5 consent-grant read (PersistLens) is not in persist 62".into())
}


/// The word in `features` that says: contact requests and invitations are given
/// in pages with their true number, all can be put away at once, and the person
/// can take none for now.
pub const FEATURE_REQUESTS_PAGED: &str = "contacts:requests_paged";

/// **0.6 contact requests** (FSD/MEMBERSHIP_INVITES.md §8 on the 0.6 rows):
/// the people who addressed an owner binding to this owner and are not yet
/// this owner's contacts, split into (pending, ignored) (CIRISServer#1060), the
/// newest arrival at this device first. Accepting is adding the person back
/// (`POST /v1/contacts {key_id: <their fedID>}`), which clears the entry.
/// An ignore answers one request: a NEW binding from the same person is a new
/// one. Where the person takes no requests for now none is pending.
pub(crate) async fn requests_split(st: &ChatState, owner: &Owner) -> Result<(Vec<Asked>, Vec<Asked>), String> {
    let all = st.rooms.asked(&owner.key_id).await.map_err(|e| e.to_string())?;
    let ignored = st.rooms.ignored(&owner.key_id).await.map_err(|e| e.to_string())?;
    let mine = st.rooms.contact_ids().await.map_err(|e| e.to_string())?;
    // A person this node refuses (a block with `"refuse": true`) is shown
    // nothing, whatever its kind (CIRISServer#1023, CC 3.4). Persist's door
    // takes no new request from them (63.3.1, `taken_anyway`), but a binding
    // held from before the block stays held (a refusal drops nothing held),
    // and it would otherwise be listed here as a request. Nothing tells the
    // sender. After an unblock it is listed again.
    let refused = crate::peer_block::refused_here(&st.engine).await;
    let shown = |a: &Asked| !mine.contains(&*a.who) && !refused.contains(&*a.who) && !refused.contains(&*a.node);
    let (mut pending, ignored) = split(&all, shown, &ignored);
    if st.rooms.who_may_ask(&owner.key_id).await.map_err(|e| e.to_string())? == WhoMayAsk::Nobody {
        pending.clear();
    }
    Ok((pending, ignored))
}

/// One request as the list gives it. A pending entry carries `accept` and
/// `ignore`, the answers this node keeps; an ignored one its `ignore_id` (the
/// request's `grant_attestation_id`; the ignore is a mark kept on this device,
/// not a row) and `unignore`. `cursor` is its place in the list.
fn request_entry(owner: &Owner, a: &Asked, ignored: bool) -> serde_json::Value {
    let (row, who) = (a.row(), &*a.who);
    let path = format!("/v1/contacts/requests/{row}/ignore");
    let mut entry = serde_json::json!({
        "kind": "contact",
        "requester_key_id": who,
        "requester_label": serde_json::Value::Null,
        "requester_node_key_id": &*a.node,
        "grant_attestation_id": row,
        "granted_by_key_id": who,
        "granted_to_key_id": owner.key_id,
        "requested_at": chrono::DateTime::from_timestamp_millis(i64::try_from(a.at_ms).unwrap_or(0))
            .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)),
        "accept": {"method": "POST", "path": "/v1/contacts", "body": {"key_id": who}},
        "cursor": a.place.to_string(),
    });
    if ignored {
        entry["ignore_id"] = serde_json::json!(row);
        entry["unignore"] = serde_json::json!({"method": "DELETE", "path": path});
    } else {
        entry["ignore"] = serde_json::json!({"method": "POST", "path": path});
    }
    entry
}

/// The newest pending requests as the list gives them.
pub(crate) async fn newest_requests(st: &ChatState, owner: &Owner) -> Result<Vec<serde_json::Value>, String> {
    let (pending, _) = requests_split(st, owner).await?;
    Ok(pending.iter().take(NEWEST).map(|a| request_entry(owner, a, false)).collect())
}

/// `GET /v1/contacts/requests?limit=&before=&ignored=true`: a page of the
/// requests, or of the ignored ones, the newest arrival first, with the numbers
/// of both (`total`, `ignored_total`) and the cursor of the next page (`next`).
/// Without a query the newest of both, as an app from before the pages reads it.
async fn list_contact_requests(
    State(st): State<ChatState>,
    headers: HeaderMap,
    Query(q): Query<BTreeMap<String, String>>,
) -> Response {
    let owner = match require_owner(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    if let Some(resp) = require_verb(
        &owner,
        crate::auth::gate::CapabilityVerb::ChatRead,
        "contacts.delegation_denied",
    ) {
        return resp;
    }
    let wanted = match Wanted::of(&q) {
        Ok(w) => w,
        Err(why) => return refuse(StatusCode::BAD_REQUEST, "contacts.bad_page", why),
    };
    let ignored = q.get("ignored").is_some_and(|v| v == "true");
    let plain = q.is_empty();
    let asked = format!("{wanted:?} {ignored} {plain}");
    st.list_once(&owner, "contacts/requests", &asked, move |st, owner| async move {
        contact_requests(&st, &owner, wanted, ignored, plain).await
    })
    .await
}

async fn contact_requests(st: &ChatState, owner: &Owner, wanted: Wanted, ignored: bool, plain: bool) -> Response {
    let (pending, away) = match requests_split(st, owner).await {
        Ok(x) => x,
        Err(e) => return refuse(StatusCode::SERVICE_UNAVAILABLE, "contacts.store_unavailable", e),
    };
    let entries = |l: &[Asked], away: bool| -> Vec<serde_json::Value> { l.iter().map(|a| request_entry(owner, a, away)).collect() };
    let (list, more) = page(if ignored { &away } else { &pending }, wanted.before, wanted.limit, |a| a.place);
    let mut answer = serde_json::json!({
        "total": pending.len(),
        "ignored_total": away.len(),
        "next": list.last().filter(|_| more).map(|a| a.place.to_string()),
    });
    answer[if ignored { "ignored" } else { "requests" }] = entries(list, ignored).into();
    if plain {
        answer["ignored"] = entries(&away[..away.len().min(NEWEST)], true).into();
    }
    Json(answer).into_response()
}

fn requests_unavailable(e: impl std::fmt::Display) -> Response {
    crate::auth::refusal::refuse_detail(
        StatusCode::SERVICE_UNAVAILABLE,
        "contacts.store_unavailable",
        "This device could not read its contact records. Nothing was changed. Try again shortly.",
        e,
    )
}

/// The owner of this node, who answers requests in person.
async fn answering_owner(st: &ChatState, headers: &HeaderMap) -> Result<Owner, Response> {
    let owner = require_owner(st, headers).await?;
    owner_only(&owner)?;
    Ok(owner)
}

/// `POST /v1/contacts/requests/ignore-all {up_to}`: put away every request up to
/// the one whose `cursor` is given, privately as [`ignore_contact_request`] does.
/// One that arrives after it is not put away unseen.
async fn ignore_all_requests(State(st): State<ChatState>, headers: HeaderMap, body: axum::body::Bytes) -> Response {
    let owner = match answering_owner(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let up_to = serde_json::from_slice::<serde_json::Value>(&body).ok().and_then(|v| v["up_to"].as_str()?.parse().ok());
    let Some(up_to) = up_to else {
        return refuse(StatusCode::BAD_REQUEST, "contacts.bad_page", "up_to is the cursor of a request in the list");
    };
    let done = async {
        let before = requests_split(&st, &owner).await?.0.len();
        st.rooms.ignore_all(&owner.key_id, up_to).await.map_err(|e| e.to_string())?;
        let (pending, away) = requests_split(&st, &owner).await?;
        Ok::<_, String>((before.saturating_sub(pending.len()), pending.len(), away.len()))
    };
    match done.await {
        Ok((ignored, total, ignored_total)) => {
            tracing::info!(ignored, total, "contacts: all requests up to a point were put away on this device");
            Json(serde_json::json!({ "ignored": ignored, "total": total, "ignored_total": ignored_total })).into_response()
        }
        Err(e) => requests_unavailable(e),
    }
}

/// `DELETE /v1/contacts/requests/ignore-all`: bring them back. What was ignored
/// one by one stays so.
async fn unignore_all_requests(State(st): State<ChatState>, headers: HeaderMap) -> Response {
    let owner = match answering_owner(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let done = async {
        let before = requests_split(&st, &owner).await?.1.len();
        st.rooms.unignore_all(&owner.key_id).await.map_err(|e| e.to_string())?;
        let (pending, away) = requests_split(&st, &owner).await?;
        Ok::<_, String>((before.saturating_sub(away.len()), pending.len(), away.len()))
    };
    match done.await {
        Ok((unignored, total, ignored_total)) => {
            Json(serde_json::json!({ "unignored": unignored, "total": total, "ignored_total": ignored_total })).into_response()
        }
        Err(e) => requests_unavailable(e),
    }
}

/// `GET` and `PUT /v1/contacts/requests/settings {who_may_ask: anyone | nobody}`,
/// for this device.
async fn read_request_settings(State(st): State<ChatState>, headers: HeaderMap) -> Response {
    let owner = match require_owner(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    match st.rooms.who_may_ask(&owner.key_id).await {
        Ok(who) => Json(serde_json::json!({ "who_may_ask": who })).into_response(),
        Err(e) => requests_unavailable(e),
    }
}

async fn set_request_settings(State(st): State<ChatState>, headers: HeaderMap, body: axum::body::Bytes) -> Response {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Set {
        who_may_ask: WhoMayAsk,
    }
    let owner = match answering_owner(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let set: Set = match serde_json::from_slice(&body) {
        Ok(s) => s,
        Err(e) => return refuse(StatusCode::BAD_REQUEST, "contacts.bad_request_settings", format!("who_may_ask is anyone or nobody: {e}")),
    };
    match st.rooms.set_who_may_ask(&owner.key_id, set.who_may_ask).await {
        Ok(()) => {
            tracing::info!(who = ?set.who_may_ask, "contacts: who may ask to be a contact was set on this device");
            Json(serde_json::json!({ "who_may_ask": set.who_may_ask })).into_response()
        }
        Err(e) => requests_unavailable(e),
    }
}

/// The owner, not a delegate: answering a request is their own act.
#[allow(clippy::result_large_err)]
fn owner_only(owner: &Owner) -> Result<(), Response> {
    if owner.caller.actor.is_some() {
        return Err(refuse(
            StatusCode::FORBIDDEN,
            "contacts.delegate_may_not_answer",
            "This sign-in acts for the owner, and that doesn't include answering contact requests. Sign in as this device's owner to answer them.",
        ));
    }
    Ok(())
}

/// `POST /v1/contacts/requests/{grant_attestation_id}/ignore` — hide a pending
/// request, privately (FSD/MEMBERSHIP_INVITES.md §8.1; CIRISServer#1060).
/// A mark in this device's sealed store, keyed by the request: never signed
/// or sent, so the requester learns nothing (as 0.5.237's local row, #820),
/// and undone by `DELETE` on the same path. The request then lists under
/// `ignored` on this device.
async fn ignore_contact_request(
    State(st): State<ChatState>,
    headers: HeaderMap,
    Path(grant_id): Path<String>,
) -> Response {
    let owner = match require_owner(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    if let Err(r) = owner_only(&owner) {
        return r;
    }
    let pending = match requests_split(&st, &owner).await {
        Ok((p, _)) => p,
        Err(e) => return requests_unavailable(e),
    };
    let Some(entry) = pending.iter().find(|a| a.row() == grant_id) else {
        return refuse(
            StatusCode::NOT_FOUND,
            "contacts.request_not_found",
            format!("{grant_id} is not a pending contact request for this owner"),
        );
    };
    let requester = entry.who.to_string();
    // Brought back from under "all of them" earlier, and put away again.
    if let Err(e) = st.rooms.keep_out_of_the_mark(&owner.key_id, &grant_id, false).await {
        return requests_unavailable(e);
    }
    if let Err(e) = st.rooms.set_contact_request_ignored(&owner.key_id, &grant_id, Some(&requester)).await {
        return crate::auth::refusal::refuse_detail(
            StatusCode::SERVICE_UNAVAILABLE,
            "contacts.store_unavailable",
            "This device could not read its contact records. Nothing was changed. Try again shortly.",
            e,
        );
    }
    direct_contact(&st, &requester, &[], false, "ignored").await;
    crate::contact_trace::contact(crate::contact_trace::REQUEST_IGNORED, &owner.key_id, &grant_id, &format!("requester={requester}"));
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "state": "ignored",
            "grant_attestation_id": grant_id,
            "ignore_id": grant_id,
        })),
    )
        .into_response()
}

/// `DELETE /v1/contacts/requests/{grant_attestation_id}/ignore` — un-ignore:
/// the mark is dropped, so the request is pending again.
async fn unignore_contact_request(
    State(st): State<ChatState>,
    headers: HeaderMap,
    Path(grant_id): Path<String>,
) -> Response {
    let owner = match require_owner(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    if let Err(r) = owner_only(&owner) {
        return r;
    }
    let away = match requests_split(&st, &owner).await {
        Ok((_, away)) => away,
        Err(e) => return requests_unavailable(e),
    };
    let ignored = away.iter().any(|a| a.row() == grant_id)
        // A mark whose request is gone can be taken off as well.
        || st.rooms.contact_request_ignores(&owner.key_id).await.is_ok_and(|m| m.contains_key(&grant_id));
    if !ignored {
        return refuse(
            StatusCode::NOT_FOUND,
            "contacts.request_not_ignored",
            format!("{grant_id} is not an ignored contact request"),
        );
    }
    // Put away by itself, or with all the others: either way it is back.
    let back = match st.rooms.set_contact_request_ignored(&owner.key_id, &grant_id, None).await {
        Ok(()) => st.rooms.keep_out_of_the_mark(&owner.key_id, &grant_id, true).await,
        e => e,
    };
    if let Err(e) = back {
        return crate::auth::refusal::refuse_detail(
            StatusCode::SERVICE_UNAVAILABLE,
            "contacts.store_unavailable",
            "This device could not read its contact records. Nothing was changed. Try again shortly.",
            e,
        );
    }
    crate::contact_trace::contact(crate::contact_trace::REQUEST_UNIGNORED, &owner.key_id, &grant_id, "mark=dropped");
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "state": "pending",
            "grant_attestation_id": grant_id,
            // No row is written to undo an ignore on 0.6: nothing to name.
            "withdrawal_id": serde_json::Value::Null,
        })),
    )
        .into_response()
}

/// `GET /v1/contacts` (0.6 rev 17, #897): the contact rows persist 62 holds,
/// one per node this node can dial (`federation::edition2::contact`, written
/// from a pasted node or user code): the node, the identity the code named
/// and its kind, and how many dial hints it carries. Local, unsigned, never
/// served to another node.
async fn list_contacts(State(st): State<ChatState>, headers: HeaderMap) -> Response {
    let owner = match require_owner(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    if let Some(resp) = require_verb(
        &owner,
        crate::auth::gate::CapabilityVerb::ChatRead,
        "contacts.delegation_denied",
    ) {
        return resp;
    }
    st.list_once(&owner, "contacts", "", |st, owner| async move { contacts(&st, &owner).await }).await
}

async fn contacts(st: &ChatState, owner: &Owner) -> Response {
    // As in `communities`: what comes while the list is read is in neither.
    let before = crate::communities::catching_up_json(st, owner, crate::rooms::Listed::People(&Default::default())).await;
    let dir = st.engine.federation_directory();
    // A contact added on ANOTHER node of this person (a device added later,
    // CIRISServer#942) is recorded here from its addressed owner binding.
    adopt_contacts_of_owner(st, owner).await;
    // `mutual`: the person has addressed an owner binding to this owner (they
    // added this owner too). Unreadable: `null`, never `false`.
    let added_me: Option<std::collections::BTreeSet<String>> = st
        .rooms
        .inbound_contact_bindings(&owner.key_id)
        .await
        .ok()
        .map(|v| v.into_iter().map(|(who, ..)| who).collect());
    st.rooms.names_ready().await;
    match ciris_persist::federation::edition2::contact::list_dial_hints(dir.as_ref()).await {
        Ok(rows) => {
            let mut contacts: Vec<serde_json::Value> = Vec::with_capacity(rows.len());
            // 0.7.8 (`FEATURE_SOURCE`): how each contact first came to this
            // device, read once a contact (a person lists once per node).
            let mut sources: std::collections::BTreeMap<String, Option<serde_json::Value>> = std::collections::BTreeMap::new();
            for h in &rows {
                // The person themselves is never their own contact: a device
                // joined by the add-device code records the dial hint of the
                // person's first node under the person's identity (client
                // dial 12-11: the joined device listed its own person).
                if h.identity.as_deref() == Some(owner.key_id.as_str()) {
                    continue;
                }
                let mutual = match (&added_me, h.identity.as_ref()) {
                    (Some(set), Some(person)) => serde_json::json!(set.contains(person)),
                    _ => serde_json::Value::Null,
                };
                // The pair room this owner holds with the person, when there
                // is one (CIRISClient#372: the row said "No messages yet"
                // beside a live chat because the node named no room).
                // Unreadable: `null`, never `false`.
                let pair = match h.identity.as_deref() {
                    Some(person) => st.rooms.pair_room(&owner.key_id, person).await.ok(),
                    None => Some(None),
                };
                let chat_community_id = pair.as_ref().and_then(|r| r.as_ref().map(|r| r.group.clone()));
                let chat_started = pair.as_ref().map(Option::is_some);
                // The name to show (0.6.7): the owner's own label for the
                // person, else what the person calls themselves, else null.
                let (alias, given) = match h.identity.as_deref() {
                    Some(person) => st.rooms.names_for(&owner.key_id, person),
                    None => (None, None),
                };
                let key = h.identity.clone().unwrap_or_else(|| h.node.clone());
                let source = match sources.get(&key) {
                    Some(s) => s.clone(),
                    None => {
                        let s = st.rooms.contact_source(&owner.key_id, &key).await.map(|s| s.json());
                        sources.insert(key, s.clone());
                        s
                    }
                };
                contacts.push(serde_json::json!({
                    "display_name": alias.clone().or_else(|| given.clone()),
                    "alias": alias,
                    "given_name": given,
                    "mutual": mutual,
                    "key_id": h.identity.clone().unwrap_or_else(|| h.node.clone()),
                    // The PERSON's fed ID, when the code named one
                    // (CIRISClient#373); `key_id` falls back to the node.
                    "fed_id": h.identity,
                    "node": h.node,
                    "identity": h.identity,
                    "kind": h.kind,
                    "dial_hints": h.hints.len(),
                    "recorded_at": chrono::DateTime::from_timestamp_millis(h.recorded_at_ms)
                        .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)),
                    "contact": true,
                }));
                // A member this node cannot state is LEFT OUT, never sent as
                // null: ciris-client 0.6.4 and earlier declare both as
                // non-null with a default, and an explicit null failed the
                // whole list there (found on 0.6.7 candidate 1).
                if let Some(o) = contacts.last_mut().and_then(serde_json::Value::as_object_mut) {
                    if let Some(room) = chat_community_id {
                        o.insert("chat_community_id".into(), serde_json::json!(room));
                    }
                    if let Some(started) = chat_started {
                        o.insert("chat_started".into(), serde_json::json!(started));
                    }
                    // Left out for a contact recorded before 0.7.8: how it
                    // came was not kept then, and it is not guessed.
                    if let Some(source) = source {
                        o.insert("source".into(), source);
                    }
                }
            }
            let mut v = serde_json::json!({"contacts": contacts, "total": contacts.len()});
            // 0.7.8: this device joined the person's others a moment ago and
            // is still getting their chats, names among them.
            let shown = contacts.iter().filter_map(|c| c.get("key_id")?.as_str().map(str::to_owned)).collect();
            let now = crate::communities::catching_up_json(st, owner, crate::rooms::Listed::People(&shown)).await.or(before.filter(|_| contacts.is_empty()));
            if let (Some(c), Some(o)) = (now, v.as_object_mut()) {
                o.insert("catching_up".into(), c);
            }
            Json(v).into_response()
        }
        Err(e) => refuse(StatusCode::SERVICE_UNAVAILABLE, "contacts.store_unavailable", e.to_string()),
    }
}






/// CC rc23 2.6.8 (persist v62.3 `ask::person::contacts_of`): the person's
/// contacts are their owner bindings addressed to one contact, each with the
/// code it was added from, and they replicate to every node of the person.
/// Record the dial hints of any contact this node has not recorded, from its
/// code, so a contact added on another of the person's devices lists and
/// dials here too. Best effort: a contact whose code is absent or does not
/// decode is skipped (logged), and nothing is refused.
pub(crate) async fn adopt_contacts_of_owner(st: &ChatState, owner: &Owner) -> usize {
    let dir = st.engine.federation_directory();
    let contacts = match crate::shared_read::contacts_of(dir.as_ref(), &owner.key_id).await {
        Ok(c) => c,
        Err(e) => {
            tracing::info!(owner = %owner.key_id, error = %e, "contacts: the person's contacts are not read yet");
            return 0;
        }
    };
    tracing::debug!(owner = %owner.key_id, contacts = contacts.len(), "contacts: the person's contacts, as their bindings state them");
    let held: std::collections::BTreeSet<String> =
        match ciris_persist::federation::edition2::contact::list_dial_hints(dir.as_ref()).await {
            Ok(l) => l.into_iter().filter_map(|h| h.identity).collect(),
            Err(_) => return 0,
        };
    // An address of theirs from another device may have been here first
    // (`rooms::addresses`): that is no contact taken over yet.
    let by_address = st.rooms.came_by_address(&owner.key_id).await;
    let mut adopted = 0;
    let mut seen = std::collections::BTreeSet::new();
    // When the person ended each contact (CIRISServer#956), read once when a
    // contact is first a candidate: a binding stated before an end the
    // person made is one whose own end has not reached this node yet, and
    // its contact is not adopted (the person removed it).
    let mut ends: Option<std::collections::BTreeMap<String, u64>> = None;
    // The names of this person's devices, read when a contact is adopted.
    let mut device_names: Option<std::collections::HashMap<String, String>> = None;
    for c in contacts.iter() {
        if seen.contains(&c.contact) {
            continue;
        }
        if held.contains(&c.contact) && !by_address.contains(&c.contact) {
            continue;
        }
        // A removal here keeps its instant: a binding stated after it is the
        // person's new yes, on whichever device, and the contact comes back
        // here too (CC 2.6.8). Unreadable: not adopted this time.
        let removed_at = st.rooms.contact_removed_at(&owner.key_id, &c.contact).await.unwrap_or(Some(u64::MAX));
        if ends.is_none() {
            // Unread, or read in part (persist waited on a row or could not
            // judge one): an end may be among what is missing, and a contact
            // adopted now would read as accepted after it. Nothing is adopted
            // this time; the next read looks again.
            match st.rooms.contact_ends(&owner.key_id).await {
                Ok(e) if e.complete => ends = Some(e.latest),
                Ok(_) => {
                    tracing::info!("contacts: the ends of the person's contacts are read in part; nothing is adopted now");
                    return adopted;
                }
                Err(e) => {
                    tracing::info!(error = %e, "contacts: the ends of the person's contacts are not read yet; nothing is adopted now");
                    return adopted;
                }
            }
        }
        let ended = ends.as_ref().and_then(|e| e.get(&c.contact)).copied();
        if removed_at.is_some() || ended.is_some() {
            let stated = st.rooms.row_asserted_at(&c.binding).await.unwrap_or(0);
            if !adopt_after(removed_at, ended, stated) {
                tracing::debug!(contact = %c.contact, removed_at_ms = ?removed_at, ended_at_ms = ?ended, stated_at_ms = stated,
                    "contacts: a contact removed or ended is not adopted from a binding stated before that");
                continue;
            }
        }
        seen.insert(c.contact.clone());
        // A contact accepted by their fed ID (the answer to their request,
        // `accept` = `POST /v1/contacts {key_id}`) states no code. It is
        // recorded here as that add records it: the contact's nodes from
        // their binding addressed to this person, else the nodes this store
        // reads as theirs, with no hint (edge dials the route the store
        // holds). Until 0.7.7 such a contact was never adopted, so a contact
        // accepted on one device never reached the person's others (round 4:
        // a contact removed on the first device and accepted again on the
        // second by request never came back on the first).
        let records = match c.contact_code.as_deref() {
            Some(code) => match dial_hints_of_code(code, owner, now_ms()) {
                Ok(r) => r,
                Err(_) => {
                    tracing::warn!(contact = %c.contact, "contacts: a contact's code did not decode; skipped");
                    continue;
                }
            },
            None => {
                let mut nodes: Vec<String> = match st.rooms.inbound_contact_bindings(&owner.key_id).await {
                    Ok(v) => v.into_iter().filter(|(who, ..)| *who == c.contact).map(|(_, node, ..)| node).collect(),
                    Err(_) => Vec::new(),
                };
                if nodes.is_empty() {
                    nodes = crate::auth::ownership::nodes_owned_by(dir.as_ref(), &c.contact).await.unwrap_or_default();
                }
                nodes.retain(|n| *n != owner.node_key_id);
                nodes.sort();
                nodes.dedup();
                if nodes.is_empty() {
                    tracing::info!(contact = %c.contact, "contacts: a contact of this person states no code and none of their nodes is known here yet; adopted later");
                    seen.remove(&c.contact);
                    continue;
                }
                nodes
                    .into_iter()
                    .map(|node| ciris_persist::federation::edition2::contact::DialHints {
                        node,
                        transport_identity: vec![0u8; 64],
                        hints: Vec::new(),
                        identity: Some(c.contact.clone()),
                        kind: Some(ciris_persist::federation::edition2::contact::ContactKind::User),
                        recorded_at_ms: now_ms(),
                    })
                    .collect()
            }
        };
        let mut ok = true;
        for h in &records {
            if let Err(e) = dir.put_dial_hints(h).await {
                tracing::warn!(contact = %c.contact, error = %e, "contacts: a contact's dial hints were not recorded");
                ok = false;
                break;
            }
        }
        if !ok {
            continue;
        }
        let named: Vec<String> = records.iter().map(|h| h.node.clone()).collect();
        if let Some(code) = c.contact_code.as_deref() {
            if let Err(e) = st.rooms.remember_contact_code(&named, code).await {
                tracing::warn!(error = %e, "contacts: an adopted contact's code is not kept");
            }
        }
        // Accepted again after this device removed it: no longer removed here.
        if removed_at.is_some() {
            if let Err(e) = st.rooms.set_contacts_removed(&owner.key_id, std::slice::from_ref(&c.contact), false).await {
                tracing::warn!(error = %e, "contacts: a contact accepted again keeps its removal mark here");
            }
            tracing::info!(contact = %c.contact, "contacts: a contact removed here was accepted again on another device of this person; it is listed again");
        }
        st.rooms.contact_taken_over(&owner.key_id, &c.contact).await;
        // Adopting is this device's acceptance of the contact (#1020, #956).
        if let Err(e) = st.rooms.note_contacts_accepted(&owner.key_id, std::slice::from_ref(&c.contact)).await {
            tracing::warn!(error = %e, "contacts: when an adopted contact was accepted is not kept on this device");
        }
        // 0.7.8 (`FEATURE_SOURCE`): it came from another device of this
        // person, and from which one, where that can be told and this node
        // knows that device's name.
        let mut stated = Vec::new();
        for b in contacts.iter().filter(|b| b.contact == c.contact) {
            stated.push((b.node.clone(), st.rooms.row_asserted_at(&b.binding).await));
        }
        let device = match first_stated_elsewhere(&stated, &owner.node_key_id) {
            Some(node) => {
                if device_names.is_none() {
                    device_names = Some(crate::self_devices::labels_for(&st.engine, &owner.key_id).await);
                }
                device_names.as_ref().and_then(|names| names.get(&node).cloned())
            }
            None => None,
        };
        if let Err(e) = st
            .rooms
            .note_contact_source(&owner.key_id, &c.contact, crate::rooms::ContactHow::OtherDevice, device)
            .await
        {
            tracing::warn!(error = %e, "contacts: how an adopted contact came is not kept on this device");
        }
        tracing::info!(contact = %c.contact, nodes = named.len(), "contacts: recorded a contact added on another device of this person");
        adopted += 1;
    }
    if adopted > 0 {
        crate::mesh_runtime::wake_store().await;
        st.rooms.contact_came();
    }
    adopted
}

/// Whether a contact stated by a live binding asserted at `stated_ms` is
/// adopted on this device (CIRISServer#956, CC 2.6.8): never removed here
/// and never ended by the person, or stated after both (the person's new
/// acceptance, on whichever device). `removed_at` is this device's removal
/// mark (`u64::MAX` for one kept before 0.7.7); `ended_at` the person's
/// latest end of it (`RoomsHost::contact_ends`).
pub(crate) fn adopt_after(removed_at: Option<u64>, ended_at: Option<u64>, stated_ms: u64) -> bool {
    removed_at.is_none_or(|r| stated_ms > r) && ended_at.is_none_or(|e| stated_ms > e)
}

/// 0.7.8 (`FEATURE_SOURCE`): **which other device of the person a contact
/// came from**: the node whose binding addressed to the contact was stated
/// first. `bindings` is every binding of the person addressed to the
/// contact, as `(the node it binds, when it was stated)`.
///
/// `None` where it cannot be told, and no device is named then: a binding
/// whose instant does not read (it may be the first), two nodes that stated
/// it in the same instant, or this node's own binding first (this node
/// signed it for a device of the person that holds no key of theirs, and no
/// row says which).
///
/// What it names is the device that first SIGNED the contact. For a contact
/// added on a device that holds no key of the person, that is the device
/// that signed for it.
pub(crate) fn first_stated_elsewhere(bindings: &[(String, Option<u64>)], this_node: &str) -> Option<String> {
    let mut first: Option<(&str, u64)> = None;
    let mut tie = false;
    for (node, at) in bindings {
        let at = (*at)?;
        match first {
            Some((n, t)) if at > t || (at == t && n == node.as_str()) => {}
            Some((_, t)) if at == t => tie = true,
            _ => {
                first = Some((node.as_str(), at));
                tie = false;
            }
        }
    }
    let (node, _) = first?;
    (!tie && node != this_node).then(|| node.to_owned())
}

/// 0.7.8 (`FEATURE_SOURCE`): **the contacts an add records on this device
/// for the first time**, each by the key the list states (the person, or the
/// node of a code that names no person). A contact that `held` names
/// already was recorded before, by some way that may not have been kept: it
/// gets no source from this add.
fn first_recorded(
    records: &[ciris_persist::federation::edition2::contact::DialHints],
    held: &[ciris_persist::federation::edition2::contact::DialHints],
) -> Vec<String> {
    let mut out: Vec<String> = records
        .iter()
        .filter(|r| match r.identity.as_deref() {
            Some(person) => !held.iter().any(|h| h.identity.as_deref() == Some(person)),
            None => !held.iter().any(|h| h.node == r.node),
        })
        .map(|r| r.identity.clone().unwrap_or_else(|| r.node.clone()))
        .collect();
    out.sort();
    out.dedup();
    out
}

#[cfg(test)]
mod source_tests {
    use super::{first_recorded, first_stated_elsewhere};
    use ciris_persist::federation::edition2::contact::DialHints;

    fn hint(node: &str, identity: Option<&str>) -> DialHints {
        DialHints {
            node: node.into(),
            transport_identity: vec![0; 64],
            hints: Vec::new(),
            identity: identity.map(str::to_owned),
            kind: None,
            recorded_at_ms: 0,
        }
    }

    /// A contact gets a source only when this add is the first record of it
    /// here. One held from before (0.7.7, say) is not given the way of a
    /// later add: its `source` stays absent.
    #[test]
    fn only_a_contact_new_to_this_device_gets_a_source() {
        let held = [hint("bo-phone", Some("bo")), hint("a-bare-node", None)];
        // Bo again, by a code that names another node of his: not new.
        assert!(first_recorded(&[hint("bo-laptop", Some("bo"))], &held).is_empty());
        // The bare node again: not new.
        assert!(first_recorded(&[hint("a-bare-node", None)], &held).is_empty());
        // Cy, by a code that names two nodes: new, once.
        let cy = [hint("cy-phone", Some("cy")), hint("cy-laptop", Some("cy"))];
        assert_eq!(first_recorded(&cy, &held), vec!["cy".to_owned()]);
        // A node held bare, now named as a person's: the person is new.
        assert_eq!(first_recorded(&[hint("a-bare-node", Some("di"))], &held), vec!["di".to_owned()]);
        assert_eq!(first_recorded(&[hint("another-node", None)], &held), vec!["another-node".to_owned()]);
    }

    /// The device a contact came from is named only when the rows tell.
    #[test]
    fn the_other_device_is_the_one_that_stated_the_contact_first() {
        let b = |node: &str, at: Option<u64>| (node.to_owned(), at);
        let both = [b("laptop", Some(10)), b("phone", Some(20))];
        assert_eq!(first_stated_elsewhere(&both, "phone"), Some("laptop".to_owned()));
        assert_eq!(first_stated_elsewhere(&[b("phone", Some(20)), b("laptop", Some(10))], "phone"), Some("laptop".to_owned()));
        // This node signed it first (for a device that holds no key): not told.
        assert_eq!(first_stated_elsewhere(&both, "laptop"), None);
        // One whose instant does not read may be the first: not told.
        assert_eq!(first_stated_elsewhere(&[b("laptop", Some(10)), b("tablet", None)], "phone"), None);
        // Two nodes in one instant: not told. The same node twice is one.
        assert_eq!(first_stated_elsewhere(&[b("laptop", Some(10)), b("tablet", Some(10))], "phone"), None);
        assert_eq!(first_stated_elsewhere(&[b("laptop", Some(10)), b("laptop", Some(10))], "phone"), Some("laptop".to_owned()));
        assert_eq!(first_stated_elsewhere(&[b("tablet", Some(10)), b("laptop", Some(10)), b("phone", Some(5))], "desk"), Some("phone".to_owned()));
        assert_eq!(first_stated_elsewhere(&[], "phone"), None);
    }
}

#[cfg(test)]
mod adopt_after_tests {
    use super::adopt_after;

    #[test]
    fn a_removed_or_ended_contact_comes_back_only_by_a_later_binding() {
        assert!(adopt_after(None, None, 0), "never removed or ended: adopted");
        assert!(!adopt_after(Some(5_000), None, 4_000), "removed here after the binding: not adopted back");
        assert!(adopt_after(Some(5_000), None, 6_000), "added again on another device after the removal");
        assert!(!adopt_after(None, Some(5_000), 5_000), "a binding whose end has not arrived yet");
        assert!(adopt_after(Some(5_000), Some(5_001), 7_000), "after both");
        assert!(!adopt_after(Some(5_000), Some(8_000), 7_000), "ended again since");
        assert!(!adopt_after(Some(u64::MAX), None, u64::MAX - 1), "a removal kept before 0.7.7 is never undone by adoption");
    }
}

// ─── POST /v1/contacts ──────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct AddContactRequest {
    /// The contact's fedID **or** their fedcode — edge's `parse_contact_input`
    /// classifies which, so this surface does not have to.
    ///
    /// `code` and `contact` are accepted as aliases: a client that has a pasted
    /// or scanned code should not have to know that the field is historically
    /// called `key_id`, and a v3 code is the ONLY input that makes a stranger
    /// reachable without the directory.
    #[serde(alias = "code", alias = "contact")]
    key_id: String,
    /// 0.7.7: also ask to connect with the person: a room of two is made and
    /// they are invited, by the node, for as long as it takes
    /// (`connect_requests`). The answer then carries `request`.
    #[serde(default)]
    connect_request: bool,
    /// As `POST /v1/chat`'s: signed rows (hex) that introduce the person's
    /// devices. Read with `connect_request` only.
    #[serde(default)]
    introduction: Vec<String>,
    /// 0.7.8 (`FEATURE_SOURCE`): the group (`community_id`) the person was
    /// picked from, when the app's add came from a group's members. The
    /// server cannot tell such an add from an ID typed in, so the app says
    /// it. It is kept as the contact's way only where that group is one of
    /// this owner's on this device.
    #[serde(default)]
    from_group: Option<String>,
}

/// What the node goes on with by itself once the contact is recorded
/// ([`crate::connect_requests`]).
struct AddWork {
    /// The id of the call.
    request_id: String,
    /// Also ask to connect; with the signed rows (hex) that introduce the
    /// person's devices.
    connect: Option<Vec<String>>,
    /// The group the app says the person was picked from (0.7.8).
    from_group: Option<String>,
}

/// `POST /v1/contacts` — add a contact by fedID.
///
/// The fedID must already be a key this node's federation directory holds: a
/// contact is a consent statement ABOUT a known key, and consenting to replicate
/// to a key with no provenance is how an announce bookmark becomes an authority.
/// Admission of a new key is a separate, deliberate act
/// (`POST /v1/federation/peering`), and keeping the two apart is the point.
async fn add_contact(
    State(st): State<ChatState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let owner = match require_owner(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    // `POST /v1/contacts` emits the SAME `consent:replication:v1` grant
    // `POST /v1/federation/peering` does, so it MUST answer to the same verb.
    // Without this a delegate an owner had explicitly denied `peer` could author
    // the identical object through the contacts door — a gate is only as narrow
    // as its widest route.
    if let Some(resp) = require_verb(
        &owner,
        crate::auth::gate::CapabilityVerb::Peer,
        "contacts.delegation_denied",
    ) {
        return resp;
    }
    let req: AddContactRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            return refuse(
                StatusCode::BAD_REQUEST,
                "contacts.malformed_body",
                format!("expected {{\"key_id\": \"…\"}}: {e}"),
            )
        }
    };
    // #921: the person's pen, so their device rows can be addressed to the
    // contact (best effort: the contact is recorded either way). A device
    // joined by the add-device code holds none: the add asks the person's
    // other node to address them (below).
    let pen = crate::communities::pen_of(&st, &headers, &owner).await.ok();
    let connect = if req.connect_request {
        if let Err(r) = crate::communities::introduction_of(&req.introduction) {
            return r;
        }
        Some(req.introduction)
    } else {
        None
    };
    let from_group = req.from_group.map(|g| g.trim().to_owned()).filter(|g| !g.is_empty());
    let work = AddWork { request_id: crate::connect_requests::id_of(&headers), connect, from_group };
    // In a task of its own (0.7.7): an app that gives up while the person is
    // looked up (up to 12 s) must not leave the contact half recorded, and a
    // request that was asked for must be made.
    match crate::workload::spawn_carried(add_contact_for_owner(st, owner, req.key_id.trim().to_owned(), pen, work)).await {
        Ok(r) => r,
        Err(e) => crate::auth::refusal::refuse_detail(
            StatusCode::SERVICE_UNAVAILABLE,
            "contacts.store_unavailable",
            "This device could not read its contact records. Nothing was changed. Try again shortly.",
            format!("the add did not finish: {e}"),
        ),
    }
}

/// The add-contact ladder for an ALREADY-AUTHORIZED owner — the body of
/// `POST /v1/contacts`, and what [`pending_contacts`] re-runs when a v3 code's
/// key body arrives (#777), so the completion is the same code path, not a copy.
/// `true` while the pinned persist cannot hold an addressed owner binding
/// safely (see [`add_contact_for_owner`]). Flip at the 62.0.5 re-pin.
const ADDRESSED_ROWS_AWAIT_PERSIST: bool = false;

/// The rows the asked nodes offered, read from edge's answers as the lookup
/// carries them (`… Fetched { pages: 1, offered: 9, already_held: 0, … }`,
/// one per node). Offered is not held: the ids were handed to the session.
pub(crate) fn rows_offered(answers: &str) -> u32 {
    answers
        .split("offered: ")
        .skip(1)
        .filter_map(|rest| rest.split(|c: char| !c.is_ascii_digit()).next()?.parse::<u32>().ok())
        .fold(0u32, u32::saturating_add)
}

#[cfg(test)]
mod rows_offered_tests {
    use super::rows_offered;

    #[test]
    fn a_lookup_that_was_offered_rows_says_how_many() {
        let field = "urn:ietf:params:oauth:ckt:sha-256:IiG: Fetched { pages: 1, offered: 9, already_held: 0, complete: true, resume: None }";
        assert_eq!(rows_offered(field), 9);
        let two = format!("{field}; urn:x: Fetched {{ pages: 0, offered: 0, already_held: 0, complete: true, resume: None }}; urn:y: Fetched {{ pages: 2, offered: 14, already_held: 3, complete: true, resume: None }}");
        assert_eq!(rows_offered(&two), 23);
        assert_eq!(rows_offered("urn:a: NotReachableWithoutCode; urn:b: NoSession"), 0);
        assert_eq!(rows_offered(""), 0);
    }
}

/// How long an add by ID alone waits for a linked node to serve the person's
/// announce package before it answers "we can't find them yet".
const BY_ID_LOOKUP_WAIT: std::time::Duration = std::time::Duration::from_secs(12);

async fn add_contact_for_owner(
    st: ChatState,
    owner: Owner,
    key_id: String,
    pen: Option<crate::rooms::Writer>,
    work: AddWork,
) -> Response {
    // 0.6 rev 18: a contact is the dial hint of each node a pasted node or
    // user code names (persist 62 `edition2::contact`: local, unsigned, never
    // served). The code is decoded by Verify's edition-2 codec; persist stores
    // the decoded fields. Dialling a recorded contact (edge `wire::anchor`,
    // the pre-seal answer, the owner rows) is not wired in edge 47.0.0.
    // Adding back by a fed ID (the request's `accept`): the person addressed
    // an owner binding to this owner, so their node is known from that row and
    // its route from the rows it carried or the canonical serves. The record
    // names no transport identity (edge then dials the route the store holds).
    // A `user` code that names no node is the person's short code: it
    // resolves through the federation directory like their bare ID (CC 2.6.8:
    // "A code that carries none resolves through the federation directory").
    // 0.6.9 refused it ("the code names no node").
    //
    // 0.7.8 (`FEATURE_SOURCE`): what was handed in is a code or an ID. Read
    // here, before a short code is turned into the ID it stands for.
    let by_code = !key_id.trim().starts_with("urn:ietf:params:oauth:ckt:sha-256:");
    // Whether the person had asked first: read below, for an add by ID.
    let mut they_asked = false;
    let key_id = match ciris_verify_core::edition2::fedcode::FedCodeE2::decode(key_id.trim()) {
        Ok(c) if c.kind == ciris_verify_core::edition2::fedcode::Kind::User && c.nodes.is_empty() => {
            ciris_verify_core::edition2::identity_ref(&c.kid)
        }
        _ => key_id,
    };
    let by_fed_id = key_id.starts_with("urn:ietf:params:oauth:ckt:sha-256:");
    let records = if by_fed_id {
        let nodes: Vec<String> = match st.rooms.inbound_contact_bindings(&owner.key_id).await {
            Ok(v) => v.into_iter().filter(|(who, ..)| *who == key_id).map(|(_, node, ..)| node).collect(),
            Err(_) => Vec::new(),
        };
        // Their owner binding addressed to this owner is held: they asked.
        they_asked = !nodes.is_empty();
        if key_id == owner.key_id || nodes.iter().any(|n| *n == owner.node_key_id) {
            return refuse(
                StatusCode::BAD_REQUEST,
                "contacts.self_contact",
                "That's your own ID — you can't add yourself as a contact.",
            );
        }
        // A STRANGER by ID alone (no code, and they have not asked first):
        // their announce package is public, and the linked nodes (the
        // canonical group by default) serve it on request. Look them up
        // before saying they cannot be found.
        let mut offered = 0u32;
        let nodes = if nodes.is_empty() {
            let t0 = std::time::Instant::now();
            let (found, answers) = st
                .rooms
                .lookup_person_nodes(&key_id, &owner.node_key_id, BY_ID_LOOKUP_WAIT)
                .await;
            tracing::info!(
                contact = %key_id,
                nodes = found.len(),
                took_ms = t0.elapsed().as_millis() as u64,
                answers = %answers,
                "contacts: looked the person up by their ID (the linked nodes were asked for their announce package)"
            );
            offered = rows_offered(&answers);
            found
        } else {
            nodes
        };
        if nodes.is_empty() {
            return crate::auth::refusal::refuse_detail(
                StatusCode::NOT_FOUND,
                "contacts.unknown_fed_id",
                "We can't find them yet. Ask them for their contact code and paste that instead: a contact code works even before their details reach this device.",
                // A linked node that answered with rows has only OFFERED
                // them: they arrive on the replication session, behind
                // whatever that session is already bringing (a new node's
                // first sync with a canonical; CIRISEdge#1103). Say so: the
                // same add works once they are in.
                if offered > 0 {
                    format!(
                        "a linked node offered {offered} rows of that identity's announce package and they have not arrived on this node yet (it is still syncing); asking again shortly works"
                    )
                } else {
                    "no linked node served an announce package for that identity, and no owner binding addressed to this owner is held from it".to_owned()
                },
            );
        }
        nodes
            .into_iter()
            .map(|node| ciris_persist::federation::edition2::contact::DialHints {
                node,
                transport_identity: vec![0u8; 64],
                hints: Vec::new(),
                identity: Some(key_id.clone()),
                kind: Some(ciris_persist::federation::edition2::contact::ContactKind::User),
                recorded_at_ms: now_ms(),
            })
            .collect()
    } else {
        match dial_hints_of_code(&key_id, &owner, now_ms()) {
            Ok(r) => r,
            Err(r) => return r,
        }
    };
    let dir = st.engine.federation_directory();
    // New vs already held: any node this code names that wasn't recorded
    // makes it a fresh add (0.5's freshly_emitted).
    let before = ciris_persist::federation::edition2::contact::list_dial_hints(dir.as_ref()).await;
    let held: std::collections::BTreeSet<String> = match &before {
        Ok(l) => l.iter().map(|h| h.node.clone()).collect(),
        Err(e) => {
            tracing::debug!(error = %e, "contacts: held dial hints unreadable; the add reads as fresh");
            Default::default()
        }
    };
    let freshly_added = records.iter().any(|h| !held.contains(&h.node));
    // 0.7.8 (`FEATURE_SOURCE`): the contacts this add records here for the
    // first time. Where what was held does not read, none is taken to be
    // new: a way is kept only for a contact known to be new.
    let first_here: Vec<String> = match &before {
        Ok(l) => first_recorded(&records, l),
        Err(_) => Vec::new(),
    };
    for h in &records {
        if let Err(e) = dir.put_dial_hints(h).await {
            return crate::auth::refusal::refuse_detail(
                StatusCode::SERVICE_UNAVAILABLE,
                "contacts.store_unavailable",
                "This device could not read its contact records. Nothing was changed. Try again shortly.",
                e,
            );
        }
    }
    // The code is the link (a node no mesh lists is reached only at the
    // address its code carries): keep it, and dial it now in the background
    // so the two nodes are linked before the first invitation needs them.
    let named: Vec<String> = records.iter().map(|h| h.node.clone()).collect();
    if !by_fed_id {
        if let Err(e) = st.rooms.remember_contact_code(&named, &key_id).await {
            tracing::warn!(error = %e, "contacts: the contact's code is not kept; it cannot be dialled again");
        }
    }
    // Added (again): no longer a removed contact on this node.
    let mut again: Vec<String> = records.iter().filter_map(|h| h.identity.clone()).collect();
    again.extend(named.iter().cloned());
    if let Err(e) = st.rooms.set_contacts_removed(&owner.key_id, &again, false).await {
        tracing::warn!(error = %e, "contacts: a re-added contact's removal mark was not cleared");
    }
    // The person accepted the contact on this device, now (a fresh add, an
    // add again, or the answer to their request): the instant the catch-up
    // hands persist as the acceptance (CIRISServer#1020, #956).
    let accepted: Vec<String> = {
        let mut v: Vec<String> = records.iter().filter_map(|h| h.identity.clone()).collect();
        v.sort();
        v.dedup();
        v
    };
    if let Err(e) = st.rooms.note_contacts_accepted(&owner.key_id, &accepted).await {
        tracing::warn!(error = %e, "contacts: when the contact was accepted is not kept on this device");
    }
    // 0.7.8 (`FEATURE_SOURCE`): how each contact new to this device came,
    // kept once. `GET /v1/contacts` states it as `source`.
    if !first_here.is_empty() {
        let from_group = match work.from_group.as_deref() {
            Some(group) => st.rooms.is_group_of(&owner.key_id, group).await,
            None => false,
        };
        let how = crate::rooms::ContactHow::of_add(by_code, they_asked, from_group);
        for contact in &first_here {
            if let Err(e) = st.rooms.note_contact_source(&owner.key_id, contact, how, None).await {
                tracing::warn!(error = %e, "contacts: how the contact came is not kept on this device");
            }
        }
    }
    let first = &records[0];
    // This request addresses the rows itself (below): the catch-up leaves the
    // contact alone meanwhile, so the rows are not signed twice
    // (`add_device::CONTACT_SETTLES`, CIRISServer#1086).
    if let Some(contact) = first.identity.as_deref() {
        crate::add_device::note_contact_added(contact);
    }
    // #921: address this person's owner binding and device occurrence to the
    // contact (a person, never a bare node), so the contact's node can fetch
    // them and invite with no by-hand introduction.
    // HELD OFF until persist 62.0.5: on b2917703 an addressed owner binding
    // held in one voice makes persist's `live_owner_of(this node)` answer no
    // owner (persist 12-05), which would break the node's own rooms. The
    // verb stays (`RoomsHost::address_to_contact`); the route does not call
    // it until the re-pin.
    let addressed: Result<bool, String> = match (&pen, first.identity.as_deref()) {
        _ if ADDRESSED_ROWS_AWAIT_PERSIST => Err("contacts.addressed_rows_await_persist".to_owned()),
        (Some(pen), Some(contact)) => st
            .rooms
            .address_to_contact(pen, contact, (!by_fed_id).then_some(key_id.as_str()))
            .await
            .map_err(|e| e.to_string()),
        // A device joined by the code holds no key of the person: the
        // person's other node addresses the rows (field 12-11: rows signed
        // with the device key are refused, CC 6.1.9, and a contact added
        // here could never invite the person).
        (None, Some(contact)) => match crate::add_device::current() {
            Some(add) => add
                .address_via_own_node(contact, (!by_fed_id).then_some(key_id.as_str()))
                .await
                .map(|()| true)
                .map_err(|e| format!("the owner's signing key is not open on this node, and the person's other node did not address the rows: {e}")),
            None => Err("the owner's signing key is not open on this node".to_owned()),
        },
        (_, None) => Ok(false),
    };
    if let Err(e) = &addressed {
        tracing::warn!(owner = %owner.key_id, error = %e, "contacts: device rows not addressed to the contact");
        // Not addressed by this request: the catch-up does it at its next
        // pass, with this device's own key if need be (CIRISServer#1020).
        if let Some(contact) = first.identity.as_deref() {
            crate::add_device::forget_contact_added(contact);
        }
    }
    // The connect request, once the contact and its addressed rows are written
    // (0.7.7). From here it is the node's own work: this call only names it. A
    // code that names a node and no person has nobody to connect with.
    let AddWork { request_id, connect, .. } = work;
    let ask_for = |person: &str, introduction: Vec<String>| crate::connect_requests::Ask {
        owner: owner.key_id.clone(),
        person: person.to_owned(),
        request_id: request_id.clone(),
        introduction,
        pen: pen.clone(),
    };
    let request: Option<serde_json::Value> = match (connect, first.identity.as_deref()) {
        (Some(introduction), Some(person)) if person != owner.key_id => {
            let ask = ask_for(person, introduction);
            match crate::connect_requests::start_apart(&st.rooms, ask).await {
                Ok(j) => Some(j.record().json()),
                Err(r) => {
                    // The contact stands; the request was not begun, and the
                    // answer says so instead of naming one.
                    tracing::warn!(refusal = %r, "contacts: the contact is recorded, but the connect request was not begun");
                    Some(serde_json::Value::Null)
                }
            }
        }
        (Some(_), _) => Some(serde_json::Value::Null),
        (None, _) => None,
    };
    // The sealed contact rows (or, when adding back, the acceptance): this
    // person's rows for the contact through the mailbox, so they arrive with no
    // link between the two nodes, and are held at the canonical while the
    // contact is away. They go once a binding key of the contact READS here;
    // asking the nodes for the contact's rows until then is the same worker's
    // job as a connect request's (0.7.7: the add used to do both, took "a node
    // offered them" for "they are here", and gave up after two minutes).
    if let Some(person) = first.identity.as_deref() {
        crate::connect_requests::send_rows_to(&st.rooms, ask_for(person, Vec::new())).await;
    }
    // The dial, in the background: the contact's node is needed from now, so
    // it (and the rest) is named to edge, which dials it through the relay,
    // and it is dialled by its code.
    {
        let rooms = st.rooms.clone();
        tokio::spawn(async move {
            let _ = rooms.want_needed_peers("contact_add").await;
            for node in &named {
                match rooms.dial_contact(node, std::time::Duration::from_secs(30)).await {
                    Some(Ok(())) => tracing::info!(node = %node, "contacts: linked to the contact's node by its code"),
                    Some(Err(e)) => tracing::warn!(node = %node, error = %e, "contacts: the contact's node was not reached by its code (it is dialled again when needed)"),
                    None => {
                        let state = rooms.contact_link_state(node).await;
                        tracing::info!(node = %node, state = %state, "contacts: no dial by code (a route is in force, or no code is kept)");
                    }
                }
            }
        });
    }
    crate::mesh_runtime::wake_store().await;
    // Adding back a person who had asked accepts their request: one line for
    // it, before the `added` line (the cross-NAT check reads it).
    if let Some(who) = first.identity.as_deref() {
        let asked = st
            .rooms
            .inbound_contact_bindings(&owner.key_id)
            .await
            .map(|v| v.iter().any(|(r, ..)| r == who))
            .unwrap_or(false);
        if asked {
            st.rooms.mark_mutual_said(&owner.key_id, who).await;
            crate::contact_trace::contact(crate::contact_trace::ACCEPT, &owner.key_id, who, "request=addressed_owner_binding");
        }
    }
    crate::contact_trace::contact(
        crate::contact_trace::ADDED,
        &owner.key_id,
        first.identity.as_deref().unwrap_or(&first.node),
        &format!(
            "kind={:?} nodes=[{}]",
            first.kind,
            records.iter().map(|h| format!("{}:{}", h.node, h.hints.len())).collect::<Vec<_>>().join(", ")
        ),
    );
    let mut answer = serde_json::json!({
            "key_id": first.identity.clone().unwrap_or_else(|| first.node.clone()),
            "identity": first.identity,
            "device_rows_addressed": addressed.is_ok(),
            "device_rows_not_addressed_reason": addressed.as_ref().err(),
            "kind": first.kind,
            "nodes": records.iter().map(|h| serde_json::json!({
                "node": h.node,
                "dial_hints": h.hints.len(),
            })).collect::<Vec<_>>(),
            "recorded_at": chrono::DateTime::from_timestamp_millis(first.recorded_at_ms)
                .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)),
            "contact": true,
            "freshly_added": freshly_added,
    });
    if let (Some(r), Some(o)) = (request, answer.as_object_mut()) {
        o.insert("request".into(), r);
    }
    (StatusCode::OK, Json(answer)).into_response()
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// 0.6 rev 18: the dial-hint records a pasted code makes: one per node it
/// names (a node code: its own endpoint; a user code: each embedded node),
/// with the code's identity and kind. Every refusal is named and nothing is
/// written on one.
#[allow(clippy::result_large_err)]
pub(crate) fn dial_hints_of_code(
    input: &str,
    owner: &Owner,
    now_ms: i64,
) -> Result<Vec<ciris_persist::federation::edition2::contact::DialHints>, Response> {
    use ciris_persist::federation::edition2::contact::{ContactKind, DialHint, DialHints};
    use ciris_verify_core::edition2::fedcode::{hint_parts, FedCodeE2, FedCodeE2Error, Hint, Kind};
    use ciris_verify_core::edition2::identity_ref;
    let input = input.trim();
    if input.is_empty() {
        return Err(refuse(
            StatusCode::BAD_REQUEST,
            "contacts.malformed_body",
            "That didn't work, and it isn't anything you did. Update CIRIS, then try again.",
        ));
    }
    let code = match FedCodeE2::decode(input) {
        Ok(c) => c,
        Err(FedCodeE2Error::EarlierForm) => {
            return Err(refuse(
                StatusCode::BAD_REQUEST,
                "contacts.code_without_pqc_commitment",
                "This code is too old to add directly. Ask them for a new one, or add them through peering.",
            ))
        }
        // Not a code at all: a bare id. 0.6 has no directory to find a
        // stranger by id; a contact starts from their code.
        Err(FedCodeE2Error::Prefix) => {
            return Err(crate::auth::refusal::refuse_detail(
                StatusCode::NOT_FOUND,
                "contacts.unknown_fed_id",
                "We can't find them yet. Ask them for their contact code and paste that instead: a contact code works even before their details reach this device.",
                "not a CIRIS-V4 code",
            ))
        }
        Err(e) => {
            return Err(crate::auth::refusal::refuse_detail(
                StatusCode::BAD_REQUEST,
                "contacts.malformed_code",
                "That code didn't come through whole. Ask the person to share it again and paste the new one.",
                e.token(),
            ))
        }
    };
    let me = identity_ref(&code.kid);
    if me == owner.key_id || me == owner.node_key_id {
        return Err(refuse(
            StatusCode::BAD_REQUEST,
            "contacts.self_contact",
            "That's your own ID — you can't add yourself as a contact.",
        ));
    }
    let (kind, nodes) = match code.kind {
        Kind::Node => {
            let Some(e) = code.endpoint.clone() else {
                return Err(code_names_no_node());
            };
            (ContactKind::Node, vec![(code.kid, e)])
        }
        Kind::User => (
            ContactKind::User,
            code.nodes.iter().map(|n| (n.kid, n.endpoint.clone())).collect(),
        ),
        Kind::Agent | Kind::Family | Kind::Community => {
            return Err(refuse(
                StatusCode::BAD_REQUEST,
                "contacts.unresolvable",
                "That isn't a person's code. Ask them for their contact code: People › Share my contact code.",
            ))
        }
    };
    if nodes.is_empty() {
        return Err(code_names_no_node());
    }
    let mut out = Vec::with_capacity(nodes.len());
    for (kid, e) in nodes {
        let node = identity_ref(&kid);
        if node == owner.node_key_id {
            return Err(refuse(
                StatusCode::BAD_REQUEST,
                "contacts.self_contact",
                "That's your own ID — you can't add yourself as a contact.",
            ));
        }
        let mut hints = Vec::with_capacity(e.hints.len());
        for h in &e.hints {
            // An unknown hint type round-trips as written (CC 2.6.8: a
            // dialler skips it); Verify's `hint_parts` does not mint one.
            let (tag, body) = match h {
                Hint::Unknown { tag, body } => (*tag, body.clone()),
                known => hint_parts(known).map_err(|e| {
                    crate::auth::refusal::refuse_detail(
                        StatusCode::BAD_REQUEST,
                        "contacts.malformed_code",
                        "That code didn't come through whole. Ask the person to share it again and paste the new one.",
                        e.token(),
                    )
                })?,
            };
            hints.push(DialHint { tag, body });
        }
        out.push(DialHints {
            node,
            transport_identity: e.transport_identity.to_vec(),
            hints,
            identity: Some(me.clone()),
            kind: Some(kind),
            recorded_at_ms: now_ms,
        });
    }
    Ok(out)
}

fn code_names_no_node() -> Response {
    refuse(
        StatusCode::BAD_REQUEST,
        "contacts.code_names_no_node",
        "That code names no device to reach them on. Ask them to share a contact code that includes one of their devices.",
    )
}

// ─── Withdrawing consent (CIRISServer#657) ──────────────────────────────────
//
// CC 1.5: consent that cannot be withdrawn is not consent. A contact IS a live
// `consent:replication` grant, and until 0.5.218 nothing in this repo could
// withdraw one — the read side already folded `withdraws`, and no route wrote
// it. Two doors, one mechanism:
//
//   * `DELETE /v1/contacts/{key_id}` — un-contact a PERSON: every live grant
//     this node's owner authored for them (their person key, and each node they
//     are bound to, which is where #472 aims a routable grant).
//   * `POST /v1/federation/peering/revoke {attestation_id}` — withdraw ONE grant
//     by id, whatever peer it names (the manage-consent card's Revoke).
//
// The `withdraws` is AUTHORED BY THE OWNER, with the owner's own pen through the
// capsule — never the node's key. Consent is the human's act (CIRISServer#599),
// so its withdrawal is too; and a grant is withdrawn only by its author, so a
// grant the MACHINE authored (the provisional pre-claim row the owner migration
// re-signs) is not one the owner can withdraw here, and is refused by name
// rather than withdrawn by the node on the owner's behalf.

/// Sign and store the owner's `withdraws` of each grant. Returns one
/// `{grant, withdraws, cohort_scope}` per grant, in order.
async fn withdraw_owner_grants(
    st: &ChatState,
    capsule: &crate::owner_signer_capsule::OwnerSignerCapsule,
    grants: &[crate::gone::persist::federation::types::Attestation],
) -> Result<Vec<serde_json::Value>, String> {
    let mut out = Vec::with_capacity(grants.len());
    for g in grants {
        // At the GRANT's own audience, so every node that holds the grant can
        // hold its withdrawal. Attested TO the peer the grant names but with no
        // subject: the owner is the grant's producer, not a subject revoking
        // someone else's claim (`attest::Spec::attested_to`).
        let spec = crate::attest::Spec::new(
            crate::gone::persist::federation::types::attestation_type::WITHDRAWS,
            g.cohort_scope.clone(),
            crate::gone::persist::federation::withdraws_attestation_envelope(
                &g.attestation_id,
                &g.attestation_type,
            ),
        )
        .attested_to(&g.attested_key_id);
        let id = crate::self_devices::emit_as_owner(&st.engine, capsule, spec)
            .await
            .map_err(|e| format!("withdraws({}): {e}", g.attestation_id))?;
        out.push(serde_json::json!({
            "grant": g.attestation_id,
            "withdraws": id,
            "cohort_scope": g.cohort_scope,
        }));
    }
    Ok(out)
}

/// A grant the NODE authored is not the owner's to withdraw, and the node will
/// not withdraw consent as itself. One sentence for both doors.
fn machine_authored_refusal(grants: Vec<String>) -> Response {
    crate::auth::refusal::refuse_with(
        StatusCode::CONFLICT,
        "consent.grant_not_owner_authored",
        "This device wrote that consent before you signed it, so it isn't yours to withdraw here, and this device will not withdraw consent on your behalf. It is still active.",
        serde_json::json!({ "grants": grants }),
    )
}

/// The owner's pen for a withdrawal, or the refusal saying why not.
async fn withdrawal_pen(
    st: &ChatState,
    headers: &HeaderMap,
    owner: &Owner,
) -> Result<crate::owner_signer_capsule::OwnerSignerCapsule, Response> {
    crate::owner_signer_capsule::acquire(
        &st.engine,
        bearer_of(headers),
        &owner.key_id,
        st.user_seed_dir.clone(),
    )
    .await
    .map_err(|e| match e {
        crate::owner_signer_capsule::CapsuleRefusal::Delegated => refuse(
            StatusCode::FORBIDDEN,
            "consent.delegate_may_not_withdraw",
            "A delegated session can't withdraw the owner's consent. The withdrawal is signed with the owner's own key.",
        ),
        other => refuse(
            StatusCode::FORBIDDEN,
            "consent.author_signer_unavailable",
            format!(
                "withdrawing consent is signed by the person who gave it, and this node \
                 cannot wield that identity right now: {other}"
            ),
        ),
    })
}

/// `DELETE /v1/contacts/{key_id}` signs the end of the contact and sends it: to
/// the person's other devices and to the contact's (0.7.7, CIRISServer#956).
pub const FEATURE_REMOVE_ENDS_CONTACT: &str = "contacts:remove-ends-contact";

/// 0.7.8: one chat per person, computed and never remembered: one row in the
/// list, the messages of every room of two with that person under it, any of
/// their ids on every chat route, and a leave that leaves all of them.
pub const FEATURE_ONE_CHAT: &str = "chat:one-per-person";
/// 0.7.8: `POST /v1/chat` takes `"create": false` and only finds.
pub const FEATURE_CHAT_FIND: &str = "chat:find";

/// Each contact of `GET /v1/contacts` says how it first came to this device
/// (0.7.8): `source: {"how", "at", "device"}`.
///
/// * `how`: `contact_request` (this person said yes to their request),
///   `other_device` (added on another device of this person), `code`,
///   `group` (picked from the members of a group; the app says so with
///   `from_group` on `POST /v1/contacts`), or `id`.
/// * `at`: when this device first recorded the contact, RFC 3339.
/// * `device`: for `other_device`, the name of the device that first signed
///   the contact, where the rows tell which it was and this node knows its
///   name; else `null`.
///
/// It is kept once and a later way never replaces it. A contact recorded
/// before 0.7.8 has no `source`: the member is left out, never guessed. A
/// contact removed and added again is a new contact with its own way.
///
/// Why: on a person's second device every contact was nameless for a while
/// (0.7.7, 2026-12-23), the list said nothing else about them, and the
/// person invited a wrong one.
pub const FEATURE_SOURCE: &str = "contacts:source";

/// `DELETE /v1/contacts/{key_id}` — remove a contact (0.6 rev 18): every
/// dial-hint record whose node or named identity is `key_id` (a person's
/// identity removes each of their nodes). A removed contact keeps none.
async fn remove_contact(
    State(st): State<ChatState>,
    headers: HeaderMap,
    axum::extract::Path(key_id): axum::extract::Path<String>,
) -> Response {
    let owner = match require_owner(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    // The same verb that ADDS a contact: a gate is only as narrow as its
    // widest route, and removing is the other half of the same record.
    if let Some(resp) = require_verb(
        &owner,
        crate::auth::gate::CapabilityVerb::Peer,
        "contacts.delegation_denied",
    ) {
        return resp;
    }
    let key_id = key_id.trim().to_owned();
    let dir = st.engine.federation_directory();
    let held = match ciris_persist::federation::edition2::contact::list_dial_hints(dir.as_ref()).await {
        Ok(h) => h,
        Err(e) => {
            return crate::auth::refusal::refuse_detail(
                StatusCode::SERVICE_UNAVAILABLE,
                "contacts.store_unavailable",
                "This device could not read its contact records. Nothing was changed. Try again shortly.",
                e,
            )
        }
    };
    let nodes: Vec<String> = held
        .iter()
        .filter(|h| h.node == key_id || h.identity.as_deref() == Some(key_id.as_str()))
        .map(|h| h.node.clone())
        .collect();
    // The contact as the person's other devices name it (their addressed
    // owner bindings): not adopted back here once removed.
    let mut names: Vec<String> = held
        .iter()
        .filter(|h| h.node == key_id || h.identity.as_deref() == Some(key_id.as_str()))
        .filter_map(|h| h.identity.clone())
        .collect();
    names.push(key_id.clone());
    names.sort();
    names.dedup();
    if nodes.is_empty() {
        return refuse(
            StatusCode::NOT_FOUND,
            "contacts.no_contact_record",
            "They aren't one of your contacts on this device.",
        );
    }
    let mut removed = Vec::with_capacity(nodes.len());
    for n in nodes {
        match ciris_persist::federation::edition2::contact::remove_dial_hints(dir.as_ref(), &n).await {
            Ok(true) => removed.push(n),
            Ok(false) => {}
            Err(e) => {
                return crate::auth::refusal::refuse_detail(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "contacts.store_unavailable",
                    "This device could not read its contact records. Nothing was changed. Try again shortly.",
                    e,
                )
            }
        }
    }
    for n in &removed {
        st.rooms.unwant_peer(n).await;
    }
    if let Err(e) = st.rooms.set_contacts_removed(&owner.key_id, &names, true).await {
        tracing::warn!(error = %e, "contacts: the removal is not kept; the contact may be adopted back from another device");
    }
    // CIRISServer#956, CC 2.6.8: "Withdrawing the binding ends the contact on
    // every node of the signer's self." The person's bindings and device
    // occurrences addressed to the contact are withdrawn, signed by the
    // person, so every node of theirs ends it (and its direct-link standing).
    // Who signs mirrors the add: the person's pen here; on a device joined by
    // the code, which holds no key of the person, the person's other node;
    // with that node away, this device's own seated key (CIRISServer#951),
    // which signs as the person, as the catch-up's addressing does.
    let people: Vec<String> = {
        let mut v: Vec<String> = held
            .iter()
            .filter(|h| h.node == key_id || h.identity.as_deref() == Some(key_id.as_str()))
            .filter_map(|h| h.identity.clone())
            .filter(|p| *p != owner.key_id)
            .collect();
        v.sort();
        v.dedup();
        v
    };
    let pen = crate::communities::pen_of(&st, &headers, &owner).await.ok();
    let mut withdrawn = 0usize;
    let mut not_withdrawn: Vec<String> = Vec::new();
    let mut signed_by: Vec<&'static str> = Vec::new();
    for person in &people {
        // (rows written, who signed them)
        let r: Result<(usize, &'static str), String> = match &pen {
            Some(pen) => st.rooms.end_contact(pen, person).await.map(|n| (n, "person_key")).map_err(|e| e.to_string()),
            None => {
                let asked = match crate::add_device::current() {
                    Some(add) => add.end_via_own_node(person).await,
                    None => Err("no add-device host on this node".to_owned()),
                };
                match asked {
                    Ok(n) => Ok((n, "persons_other_node")),
                    Err(e) => match st.rooms.seated_device_pen(&owner.key_id).await {
                        Ok(Some(dev)) => st
                            .rooms
                            .end_contact(&dev, person)
                            .await
                            .map(|n| (n, "this_devices_seated_key"))
                            .map_err(|r| format!("{e}; this device's own key: {r}")),
                        _ => Err(format!("the owner's signing key is not open on this node, and the person's other node did not end the contact: {e}")),
                    },
                }
            }
        };
        match r {
            Ok((n, by)) => {
                tracing::info!(owner = %owner.key_id, contact = %person, rows = n, signed_by = by,
                    "contacts: the rows addressed to a removed contact are withdrawn");
                withdrawn += n;
                signed_by.push(by);
            }
            Err(e) => {
                tracing::warn!(owner = %owner.key_id, contact = %person, error = %e,
                    "contacts: the rows addressed to a removed contact are not withdrawn; the removal stays on this device");
                not_withdrawn.push(e);
            }
        }
    }
    crate::contact_trace::contact(crate::contact_trace::REMOVED, &owner.key_id, &key_id, &format!("nodes={removed:?} withdrawn={withdrawn}"));
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "key_id": key_id,
            "removed": removed,
            // The rows addressed to the contact that were withdrawn (#956):
            // `rows_withdrawn` counts them; `withdrawal_not_signed_reason` says
            // why, when the removal stays on this device only.
            "rows_withdrawn": withdrawn,
            // Who signed: `person_key`, `persons_other_node` or
            // `this_devices_seated_key`, one per contact ended.
            "withdrawal_signed_by": signed_by,
            "withdrawn_everywhere": not_withdrawn.is_empty(),
            "withdrawal_not_signed_reason": (!not_withdrawn.is_empty()).then(|| not_withdrawn.join("; ")),
        })),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
struct RevokeGrantRequest {
    /// The `consent:replication` grant to withdraw (`consent_attestation_id` on
    /// a contact, `attestation_id` on a peering).
    attestation_id: String,
}

/// `POST /v1/federation/peering/revoke` — withdraw one replication grant.
async fn revoke_grant(
    State(st): State<ChatState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let owner = match require_owner(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    if let Some(resp) = require_verb(
        &owner,
        crate::auth::gate::CapabilityVerb::Peer,
        "consent.delegation_denied",
    ) {
        return resp;
    }
    let req: RevokeGrantRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            return refuse(
                StatusCode::BAD_REQUEST,
                "consent.malformed_body",
                format!("expected {{\"attestation_id\": \"…\"}}: {e}"),
            )
        }
    };
    let id = req.attestation_id.trim().to_owned();
    // A LIVE grant for this node — the same fold the contacts list and the
    // replication send-set read. A withdrawn grant, a grant for another machine,
    // or an id that is not a grant at all are one answer: nothing here to revoke.
    let grants =
        match crate::peer::live_consent_grants_for_machine(&st.engine, &owner.node_key_id).await {
            Ok(g) => g,
            Err(e) => {
                return refuse(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "consent.store_unavailable",
                    format!("consent peer set: {e:#}"),
                )
            }
        };
    let Some(grant) = grants.into_iter().find(|g| g.attestation_id == id) else {
        return refuse(
            StatusCode::NOT_FOUND,
            "consent.grant_not_live",
            format!("{id} is not a live replication grant for this node"),
        );
    };
    if grant.attesting_key_id != owner.key_id {
        return machine_authored_refusal(vec![grant.attestation_id]);
    }
    let capsule = match withdrawal_pen(&st, &headers, &owner).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let withdrawn = match withdraw_owner_grants(&st, &capsule, std::slice::from_ref(&grant)).await {
        Ok(w) => w,
        Err(e) => {
            return refuse(
                StatusCode::INTERNAL_SERVER_ERROR,
                "consent.withdraw_failed",
                format!("the withdrawal could not be stored: {e}"),
            )
        }
    };
    tracing::info!(
        owner = %owner.key_id,
        grant = %id,
        peers = ?grant.subject_key_ids,
        "consent: the owner withdrew a replication grant (CIRISServer#657)"
    );
    let _ = crate::compose::kick_replication("consent:revoke");
    Json(serde_json::json!({
        "attestation_id": id,
        "peer_key_ids": grant.subject_key_ids,
        "withdraws": withdrawn[0]["withdraws"],
        "cohort_scope": grant.cohort_scope,
    }))
    .into_response()
}

// ─── POST /v1/chat ──────────────────────────────────────────────────────────

/// The contacts and chat router. Chat and rooms (0.6 rev 6) are
/// [`crate::communities::routes`]; contacts are below.
pub fn router(
    engine: Arc<Engine>,
    node_signer: Arc<crate::gone::edge::identity::LocalSigner>,
    user_seed_dir: std::path::PathBuf,
    rooms: crate::rooms::RoomsHost,
) -> Router {
    crate::names::configure(user_seed_dir.clone());
    // The kept names are read at boot, so the sign-in screen can name the
    // owner before anyone has signed in.
    if let Ok(rt) = tokio::runtime::Handle::try_current() {
        let r = rooms.clone();
        rt.spawn(async move {
            // 0.7.8, before anything asks which room is the chat.
            r.forget_old_pair_notes().await;
            r.names_ready().await;
        });
    }
    // 0.7.7: the connect requests an earlier run left open go on.
    crate::connect_requests::configure(&rooms, user_seed_dir.clone());
    let state = ChatState {
        engine,
        user_seed_dir,
        node_signer,
        rooms,
        answers: Arc::default(),
    };
    // 0.7.2: this device's open removal requests renew and land by themselves.
    if tokio::runtime::Handle::try_current().is_ok() {
        crate::device_removal::spawn_removals(state.clone());
        // 0.7.14 (#1112): a block holds on all of a person's devices.
        crate::block_everywhere::spawn(Arc::clone(&state.engine), state.rooms.clone(), state.user_seed_dir.clone());
        // 0.7.14 (#665): this device counts the votes on the reports of its rooms.
        crate::room_moderation::spawn_count(state.clone());
    }
    Router::new()
        .route(
            "/v1/contacts",
            axum::routing::get(list_contacts).post(add_contact),
        )
        .route(
            "/v1/contacts/requests",
            axum::routing::get(list_contact_requests),
        )
        .route(
            "/v1/contacts/requests/ignore-all",
            axum::routing::post(ignore_all_requests).delete(unignore_all_requests),
        )
        .route(
            "/v1/contacts/requests/settings",
            axum::routing::get(read_request_settings).put(set_request_settings),
        )
        .route(
            "/v1/contacts/requests/{grant_id}/ignore",
            axum::routing::post(ignore_contact_request).delete(unignore_contact_request),
        )
        .route(
            "/v1/contacts/{key_id}",
            axum::routing::delete(remove_contact),
        )
        .route(
            "/v1/federation/peering/revoke",
            axum::routing::post(revoke_grant),
        )
        .merge(crate::communities::routes())
        // 0.7.7: requests to connect with a person, and what became of them.
        .merge(crate::connect_requests::routes())
        // 0.7.7: flag, clear and reveal a room item (CIRISServer#911).
        .merge(crate::room_moderation::routes())
        // 0.7.7: the block (CIRISServer#1023): it leaves rooms with the person's pen.
        .merge(crate::peer_block::routes())
        // CALLS (0.6 rev 7): the 0.5.255 member call routes on edge 47.
        .merge(crate::call_routes::routes())
        .merge(crate::emergency_compose::routes())
        .merge(crate::capacity_consent::routes())
        // 0.7.11: the owner's agents and the places each runs in (CIRISAgent#840).
        .merge(crate::agent_places::routes())
        .merge(crate::self_age::routes())
        .merge(crate::self_network::routes())
        .merge(crate::names::routes())
        .merge(crate::notification_routes::routes())
        .with_state(state)
        // A list asked for after one of these is done is never answered from
        // before it (`crate::shared_read`).
        .layer(axum::middleware::from_fn(crate::shared_read::count_writes))
}


