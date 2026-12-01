//! **Contacts + user chat** — the owner-facing surface over the substrate that
//! was already there.
//!
//! Nothing here is a new plane. Every object this module writes is a CEG object
//! persist already types, and every read is a persist reader:
//!
//! | route | the CEG object it moves | the persist primitive |
//! |---|---|---|
//! | `GET /v1/contacts` | `consent:replication:v1` grants, revocation-folded | [`crate::peer::live_consent_grants`] → `list_live_consent_grants_by` |
//! | `POST /v1/contacts` | one `consent:replication:v1` grant | [`crate::peer::ensure_replication_consent_covers`] |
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
use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::{Path, State};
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

/// What an omitted `content_type` means.
const DEFAULT_CONTENT_TYPE: &str = "text/plain";

/// Message-body ceiling. Persist's own cap is the 1 MiB
/// `MAX_ATTESTATION_ENVELOPE_BYTES` over the CANONICAL envelope; refusing far
/// below it here means a client gets a typed `chat.message_too_large` instead of
/// an opaque substrate `EnvelopeTooLarge` after the row was already built.
const MAX_MESSAGE_BYTES: usize = 16 * 1024;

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

/// What the AUTHOR is — edge's vocabulary, not a second one of ours.
/// `person` consents, `agent` is owned by a person and cannot consent for them,
/// `node` is the box. `unknown` is honest: resolution genuinely stalls while a
/// key body is in flight, and guessing "person" there would put a stranger's
/// name on an agent's words.
/// **Who signs a room's membership** — the founding record, the proposal, the
/// acceptance, a joiner's intent: the PERSON, with their own pen. An invitation
/// is the person's act, not their machine's.
///
/// These rows were signed with `st.node_signer`, the ENGINE key. On a
/// standalone node that is the node, which persist lifts to its owner; on a
/// split home (an agent embedding the node, 0.5.189 and later) it is the AGENT
/// key — its own self, with no owner-binding — so a founding record read as
/// unsigned by its founder (`membership_founding_member_unsigned`,
/// CIRISPersist#955; every `POST /v1/chat` 500 on the five-platform run of
/// 2026-10-27). The owner's signing key is always available in production; a
/// delegated session cannot wield it and is refused.
async fn membership_pen(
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
            "chat.delegation_denied",
            // The bundle's sentence for this id (the guard pins it); the
            // reason — the invitation is the owner's own act — is the doc above.
            "This session's delegation does not grant that action.",
        ),
        other => refuse(
            StatusCode::FORBIDDEN,
            "chat.author_signer_unavailable",
            format!(
                "an invitation is signed by the person who sends it, and this node cannot \
                 wield that identity right now: {other:?}"
            ),
        ),
    })
}

fn author_kind_str(kind: &crate::gone::edge::contact::IdentityKind) -> &'static str {
    todo!("0.6 rev1: author_kind_str used a substrate API that is gone ([E0599] no associated function or constant named Person found for struct IdentityKind in the current scope: associated function or constant )")
}

/// The moderation duties `who` holds in `community_id`, memoised per transcript.
///
/// Three calls to persist's CC 4.5.4 predicate, one per duty scope. Memoised
/// because a busy channel has few authors and many messages, and the predicate
/// walks a delegation chain each time.
///
/// A read error is NOT a duty. `is_named_moderator` is already fail-closed on
/// anything it cannot establish; a transport-level failure here is treated the
/// same way, because the alternative — showing a moderator badge on a directory
/// error — puts authority on screen that nothing verified.
async fn duties_of(
    directory: &dyn crate::gone::persist::federation::FederationDirectory,
    cache: &mut HashMap<String, Vec<&'static str>>,
    who: &str,
    community_id: &str,
) -> Vec<&'static str> {
    todo!("0.6 rev1: duties_of used a substrate API that is gone ([E0061] this function takes 5 arguments but 4 arguments were supplied)")
}

/// **What the viewer may do to this room's content** — `viewer_duties` on the
/// transcript and on the room's drive listing (client ask, CSD-091/CSD-110).
/// The same walk as each author's `author_duties` and as persist's §11.10 duty
/// gate, so a client offers the hamburger's moderation actions exactly when
/// the write would be admitted. Empty = not a duty holder; a node that predates
/// the field leaves it absent.
pub(crate) async fn viewer_duties(
    directory: &dyn crate::gone::persist::federation::FederationDirectory,
    who: &str,
    community_id: &str,
) -> Vec<&'static str> {
    duties_of(directory, &mut HashMap::new(), who, community_id).await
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
    todo!("0.6 rev1: direct_contact used a substrate API that is gone ([E0599] no method named allow_direct_contact found for reference &Arc<ReticulumTransport> in the current scope: method not found in &Arc<Ret)")
}

/// Turn edge's [`LadderStall`](ciris_edge::contact::LadderStall) into a refusal.
///
/// The stall vocabulary is deliberately not a wrapper over mechanical errors —
/// edge calls it "the axis a human acts on" — so this maps it onto that axis and
/// nothing else. Two of these are not failures at all: `NotYetDiscovered` and
/// `Unreachable` resolve themselves, one waiting on the directory and one on the
/// peer, and saying so is the difference between "try again in a minute" and
/// "something is broken".
///
/// Where edge names a rung, the message says which one, because
/// `Rung::previous()` exists precisely because "a failure is nearly always the
/// previous rung not having completed".
fn contact_stall_refusal(stall: &crate::gone::edge::contact::LadderStall) -> Response {
    todo!("0.6 rev1: contact_stall_refusal used a substrate API that is gone ([E0223] ambiguous associated type)")
}

/// `(author_kind, relation)` for one author, memoised per transcript.
///
/// ── STEWARD, NOT OWNER, FOR AN AGENT ────────────────────────────────────────
///
/// This asked `contact::resolve`, whose lens answers `owner_of` — persist's CC
/// 3.2 OWNER-BINDING walk, which is about NODES and is dimension-restricted to
/// owner-binding edges. An agent is not owned, it is STEWARDED: if an agent
/// participates in the federation it has a responsible named human, and that
/// relation is `steward_bindings_of`, not `owner_of`.
///
/// The consequence of getting it wrong was silent and specific: `owner_of(agent)`
/// returns `None`, `resolve` stalls, and the reader reported the user's OWN agent
/// as `author_kind: unknown, relation: other` — a machine speaking for them,
/// rendered as a stranger.
///
/// `steward_bindings_of` is the right question for every author kind, because its
/// first clause is "`k`'s own key is `user`-role ⇒ `k` steward-binds itself": a
/// person resolves to themselves, an agent to its responsible human, a node to
/// its steward. One call, one answer, and persist's own enumeration rather than a
/// second walk — the same way `safety::named` composes `is_named_moderator`.
async fn author_facts(
    directory: &dyn crate::gone::persist::federation::FederationDirectory,
    cache: &mut HashMap<String, (&'static str, &'static str)>,
    author: &str,
    owner_key_id: &str,
) -> (&'static str, &'static str) {
    todo!("0.6 rev1: author_facts used a substrate API that is gone ([E0599] no associated function or constant named from_identity_type found for struct IdentityKind in the current scope: associated function )")
}

/// A transcript that cannot be read YET — 200, with the reason in the history.
///
/// The shape is the ordinary transcript shape plus a `handshake` object, so a
/// client renders it the same way it renders messages: the note goes in the
/// conversation, in order, where "Request to join chat sent" belongs. No new
/// screen, no error dialog, and nothing for the client to invent.
///
/// `message_id` is what a localized client looks up; `message` is the English it
/// renders until the bundle carries that id (CIRISClient#36). Both are here on
/// purpose — a client that only had the id would show a blank line for exactly
/// the users least able to guess what happened.
/// What federation discovery needs from EACH side of a conversation, read from
/// THIS node's directory — and the sentence to say when a side is short.
///
/// A community row's audience is its members' NODES (CC 5.2). To deliver a room
/// row, the SENDING node walks the recipient node → its owner → "is that owner a
/// member"; the walk is answered from replicated owner-bindings, and the only
/// binding a peer may hold is the federation-scoped one the owner publishes by
/// ANNOUNCING. So a handshake that never completes is one of exactly two
/// things, and they are on opposite sides of the wire:
///
/// * THIS node has not announced — the peer cannot place us in the audience,
///   so nothing they publish for the room ever leaves their node in our
///   direction. Fix: `POST /v1/federation/announce`, as the owner.
/// * THE PEER resolves to no node here — their binding is not held at
///   federation scope in this directory: they have not announced (P2P-only, a
///   supported mode), or their announce has not replicated yet.
///
/// Both read identically from the room ("waiting for them"), which is why the
/// room's own note stays localized and neutral and THIS sentence is logged and
/// returned as a developer `hint` beside it.
struct DiscoveryStanding {
    peer: String,
    mine_announced: bool,
    peer_nodes: Vec<String>,
}

impl DiscoveryStanding {
    async fn of(engine: &Engine, node_key_id: &str, peer_fed_id: &str) -> Self {
    todo!("0.6 rev1: of used a substrate API that is gone ([E0599] no associated function or constant named new found for struct PersistLens in the current scope: associated function or constant not )")
}

    /// `None` when both sides are resolvable here and a stall is only time.
    fn hint(&self) -> Option<String> {
        if !self.mine_announced {
            return Some(
                "THIS node has not announced: its owner-binding is held at cohort_scope `self` \
                 only, so the other party's node cannot walk this node → its owner and cannot \
                 place it in the room's audience. Everything they publish for this room is \
                 withheld at THEIR side (\"the recipient is not in the row's audience\"). \
                 Announce as the owner: POST /v1/federation/announce (the wizard's default)."
                    .to_string(),
            );
        }
        if self.peer_nodes.is_empty() {
            return Some(format!(
                "{} resolves to no node in this directory: their owner→node binding is not \
                 held here at federation scope. Either they have not announced (P2P-only by \
                 design) or their announce has not replicated yet (one anti-entropy round; \
                 the peering grant must cover `self:delegates_to:`). Nothing can be delivered \
                 to them until it does.",
                self.peer
            ));
        }
        None
    }

    /// Log it where the stall is observed. WARN when a side is short, INFO when
    /// the wait is only time — a poller reading the log sees which.
    fn log(&self, site: &str, room: &str) {
        match self.hint() {
            Some(hint) => tracing::warn!(
                site,
                room,
                peer = %self.peer,
                mine_announced = self.mine_announced,
                peer_nodes = self.peer_nodes.len(),
                "chat: handshake cannot complete — {hint}"
            ),
            None => tracing::info!(
                site,
                room,
                peer = %self.peer,
                peer_nodes = self.peer_nodes.len(),
                "chat: handshake waiting on replication only — both sides resolve here; \
                 the missing row crosses on the next anti-entropy round"
            ),
        }
    }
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
            "missing bearer session token",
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
                "contacts and chat are owner (SYSTEM_ADMIN) surfaces",
            ))
        }
        Ok(None) => {
            return Err(refuse(
                StatusCode::UNAUTHORIZED,
                "auth.owner_gate.invalid_session",
                "invalid or expired session",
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
                "this node has no responsible party (owner-binding) — contacts and chat \
                 are refused (CC 3.2 / CC 1.13.5). Claim ownership first via POST /v1/setup/root.",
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

/// **Who is in a room NOW** — persist's one roster fold (record ∪ widenings −
/// revocations, latest event wins, a removal wins a tie; persist v48,
/// CIRISPersist#860), never `community.members`.
///
/// The record is the FOUNDING roster and v48 never rewrites it to grow: an
/// added member exists only on the widening plane, a removed one only on the
/// revocation plane. Every membership decision in this module and in
/// `communities` reads through here or through persist's
/// `is_active_community_member`; `tests/no_raw_roster_reads.rs` fails the
/// build on a raw `.members` read.
pub(crate) async fn active_roster(
    directory: &dyn crate::gone::persist::federation::FederationDirectory,
    community: &crate::gone::persist::federation::types::Community,
) -> Result<Vec<crate::gone::persist::federation::types::CommunityMember>, String> {
    crate::gone::persist::federation::effective_roster(directory, community)
        .await
        .map_err(|e| format!("effective_roster({}): {e:#}", community.community_key_id))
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
    let Some(owner) = crate::gone::persist::federation::admission::owner_of(dir.as_ref(), node_key_id)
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
    todo!("0.6 rev1: contact_persons used a substrate API that is gone ([E0599] no associated function or constant named new found for struct PersistLens in the current scope: associated function or constant not )")
}

/// **Contact requests waiting on this node's owner** — the people who added
/// them and whom they have not added back.
///
/// A contact is consent each side authors: a live `consent:replication:v1`
/// grant covering `chat:`. `GET /v1/contacts` lists the grants THIS owner signed;
/// nothing listed the grants other people signed naming them, so a request was
/// invisible until the owner happened to add the person themselves (the Eric ×
/// Francesco gap). This is that reader: grants naming the owner's fedID or this
/// node's keys, signed by someone else, live (not withdrawn, not expired),
/// covering `chat:`, from a PERSON (not infrastructure, not the owner's own
/// devices), and not yet answered: the person is not already a contact. One
/// entry per person, newest grant first. Accepting is adding them back
/// (`POST /v1/contacts {key_id}`).
pub(crate) async fn incoming_contact_requests(
    engine: &Engine,
    owner_key_id: &str,
    node_key_id: &str,
) -> Result<Vec<serde_json::Value>, String> {
    Ok(contact_requests_split(engine, owner_key_id, node_key_id)
        .await?
        .0)
}

/// The dimension of an IGNORE (FSD/MEMBERSHIP_INVITES.md §8.1): the owner's
/// local-tier `scores` row citing a request grant. Local tier, never promoted,
/// so the requester learns nothing (CC 5.3.2.4.1); reversible by a local
/// `withdraws` under the same dimension citing the ignore.
pub const CONTACT_IGNORED_DIMENSION: &str = "contact:request:ignored:v1";

/// The owner's live ignores: request grant id → the ignore row's id. Folds the
/// owner's local `withdraws` (an un-ignore) over their local ignores.
async fn live_ignores(
    engine: &Engine,
    owner_key_id: &str,
) -> Result<HashMap<String, String>, String> {
    use crate::gone::persist::federation::attestation_query::{AttestationQuery, QueryTier, FOLD_PAGE};
    let dir = engine.federation_directory();
    let mut rows: Vec<Attestation> = Vec::new();
    let mut pages = AttestationQuery::by(owner_key_id, FOLD_PAGE)
        .tier(QueryTier::Local)
        .dimension(CONTACT_IGNORED_DIMENSION)
        .pages();
    while let Some(page) = pages
        .next(dir.as_ref())
        .await
        .map_err(|e| format!("ignores by {owner_key_id}: {e:#}"))?
    {
        rows.extend(page);
    }
    let cited = |r: &Attestation| {
        r.attestation_envelope
            .get(crate::gone::persist::federation::envelope::paths::REFERENCES_ATTESTATION_ID)
            .and_then(|v| v.as_str())
            .map(str::to_owned)
    };
    let withdrawn: std::collections::HashSet<String> = rows
        .iter()
        .filter(|r| r.attestation_type == attestation_type::WITHDRAWS)
        .filter_map(cited)
        .collect();
    Ok(rows
        .iter()
        .filter(|r| r.attestation_type == attestation_type::SCORES)
        .filter(|r| !withdrawn.contains(&r.attestation_id))
        .filter_map(|r| cited(r).map(|grant| (grant, r.attestation_id.clone())))
        .collect())
}

/// Every unanswered request, split into (pending, ignored). An ignored request
/// carries its `ignore_id` (to un-ignore). A NEW grant from the same person is a
/// new request: an ignore answers one grant.
pub(crate) async fn contact_requests_split(
    engine: &Engine,
    owner_key_id: &str,
    node_key_id: &str,
) -> Result<(Vec<serde_json::Value>, Vec<serde_json::Value>), String> {
    todo!("0.6 rev1: contact_requests_split used a substrate API that is gone ([E0433] cannot find contact_trace in crate: could not find contact_trace in the crate root)")
}

async fn all_contact_requests(
    engine: &Engine,
    owner_key_id: &str,
    node_key_id: &str,
) -> Result<Vec<serde_json::Value>, String> {
    let (contacts, _) = contact_persons(engine, owner_key_id, node_key_id).await?;
    Ok(inbound_chat_grants(engine, owner_key_id, node_key_id)
        .await?
        .into_iter()
        .filter(|(person, _)| !contacts.contains(person))
        .map(|(_, entry)| entry)
        .collect())
}

/// The fedID's self-chosen label: a fedID key is `<label>-<fingerprint>` (FSD-002),
/// and the label is what the person typed at mint. Their own claim, never
/// verified — stated so a client need not parse key ids.
fn self_label(key_id: &str) -> Option<String> {
    let (label, fp) = key_id.rsplit_once('-')?;
    (fp.len() == 10
        && fp
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()))
    .then(|| label.to_owned())
}

/// Every live chat-covering grant another PERSON signed naming this owner or
/// node, one entry per person (newest grant), answered or not: the people who
/// have added this owner. `GET /v1/contacts` reads it for `mutual`;
/// [`all_contact_requests`] drops the people already added back.
async fn inbound_chat_grants(
    engine: &Engine,
    owner_key_id: &str,
    node_key_id: &str,
) -> Result<Vec<(String, serde_json::Value)>, String> {
    todo!("0.6 rev1: inbound_chat_grants used a substrate API that is gone ([E0599] no associated function or constant named new found for struct PersistLens in the current scope: associated function or constant not )")
}

/// `GET /v1/contacts/requests` — [`incoming_contact_requests`] for the owner.
async fn list_contact_requests(State(st): State<ChatState>, headers: HeaderMap) -> Response {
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
    match contact_requests_split(&st.engine, &owner.key_id, &owner.node_key_id).await {
        Ok((requests, ignored)) => {
            let total = requests.len();
            (
                StatusCode::OK,
                Json(
                    serde_json::json!({ "requests": requests, "total": total, "ignored": ignored }),
                ),
            )
                .into_response()
        }
        Err(e) => refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "contacts.store_unavailable",
            e,
        ),
    }
}

/// The owner, not a delegate: answering a request is their own act.
#[allow(clippy::result_large_err)]
fn owner_only(owner: &Owner) -> Result<(), Response> {
    if owner.caller.actor.is_some() {
        return Err(refuse(
            StatusCode::FORBIDDEN,
            "contacts.delegate_may_not_answer",
            "answering a contact request is the owner's own act",
        ));
    }
    Ok(())
}

/// `POST /v1/contacts/requests/{grant_attestation_id}/ignore` — hide a pending
/// request, privately (FSD/MEMBERSHIP_INVITES.md §8.1). The owner's local-tier
/// `contact:request:ignored:v1` row citing the grant; never promoted, so the
/// requester learns nothing.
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
    let pending = match contact_requests_split(&st.engine, &owner.key_id, &owner.node_key_id).await
    {
        Ok((p, _)) => p,
        Err(e) => {
            return refuse(
                StatusCode::SERVICE_UNAVAILABLE,
                "contacts.store_unavailable",
                e,
            )
        }
    };
    let Some(entry) = pending
        .iter()
        .find(|e| e["grant_attestation_id"].as_str() == Some(grant_id.as_str()))
    else {
        return refuse(
            StatusCode::NOT_FOUND,
            "contacts.request_not_found",
            format!("{grant_id} is not a pending contact request for this owner"),
        );
    };
    if let Some(requester) = entry["requester_key_id"].as_str() {
        direct_contact(&st, requester, &[], false, "ignored").await;
    }
    let envelope = serde_json::json!({
        (crate::gone::persist::federation::envelope::paths::DIMENSION): CONTACT_IGNORED_DIMENSION,
        (crate::gone::persist::federation::envelope::paths::REFERENCES_ATTESTATION_ID): grant_id,
        "requester_key_id": entry["requester_key_id"],
    });
    match insert_local(
        &st.engine,
        &owner.key_id,
        attestation_type::SCORES,
        envelope,
    )
    .await
    {
        Ok(ignore_id) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "state": "ignored",
                "grant_attestation_id": grant_id,
                "ignore_id": ignore_id,
            })),
        )
            .into_response(),
        Err(e) => refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "contacts.store_unavailable",
            e,
        ),
    }
}

/// `DELETE /v1/contacts/requests/{grant_attestation_id}/ignore` — un-ignore: a
/// local `withdraws` citing the ignore, so the request is pending again.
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
    let ignore_id = match live_ignores(&st.engine, &owner.key_id).await {
        Ok(m) => match m.get(&grant_id) {
            Some(id) => id.clone(),
            None => {
                return refuse(
                    StatusCode::NOT_FOUND,
                    "contacts.request_not_ignored",
                    format!("{grant_id} is not an ignored contact request"),
                )
            }
        },
        Err(e) => {
            return refuse(
                StatusCode::SERVICE_UNAVAILABLE,
                "contacts.store_unavailable",
                e,
            )
        }
    };
    let envelope = serde_json::json!({
        (crate::gone::persist::federation::envelope::paths::DIMENSION): CONTACT_IGNORED_DIMENSION,
        (crate::gone::persist::federation::envelope::paths::REFERENCES_ATTESTATION_ID): ignore_id,
    });
    match insert_local(
        &st.engine,
        &owner.key_id,
        attestation_type::WITHDRAWS,
        envelope,
    )
    .await
    {
        Ok(withdrawal_id) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "state": "pending",
                "grant_attestation_id": grant_id,
                "withdrawal_id": withdrawal_id,
            })),
        )
            .into_response(),
        Err(e) => refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "contacts.store_unavailable",
            e,
        ),
    }
}

/// One owner-attested local-tier row (never promoted): no subject, cohort self.
async fn insert_local(
    engine: &Engine,
    owner_key_id: &str,
    attestation_type: &str,
    envelope: serde_json::Value,
) -> Result<String, String> {
    let input = crate::gone::persist::federation::types::LocalAttestationInput {
        attestation_id: None,
        attesting_key_id: owner_key_id.to_owned(),
        attested_key_id: Some(owner_key_id.to_owned()),
        attestation_type: attestation_type.to_owned(),
        weight: None,
        expires_at: None,
        attestation_envelope: crate::attest::envelope_core(envelope)
            .map_err(|e| format!("envelope: {e}"))?,
        subject_key_ids: Vec::new(),
        cohort_scope: cohort_scope::SELF.to_owned(),
        scrub_signature_classical: None,
        scrub_signature_pqc: None,
    };
    engine
        .federation_directory()
        .attestation_insert_local(input)
        .await
        .map_err(|e| format!("insert {attestation_type} ({CONTACT_IGNORED_DIMENSION}): {e:#}"))
}

async fn list_contacts(State(st): State<ChatState>, headers: HeaderMap) -> Response {
    todo!("0.6 rev1: list_contacts used a substrate API that is gone ([E0061] this function takes 0 arguments but 2 arguments were supplied)")
}

/// A contact nothing has been heard from for this long is shown as stale. The
/// person may simply be away, or may have reinstalled and become a new person,
/// which nothing here can tell apart: so it is a label, and nothing is removed.
const CONTACT_STALE_AFTER_DAYS: i64 = 14;

/// How far an add has got, for the person who made it (`GET /v1/contacts`
/// `reach`). `connected`: they added this owner back. `sent`: the grant names a
/// node of theirs and travels, with no answer yet. `waiting_to_reach`: no node
/// of theirs is known here, so nothing has left this node for them.
fn contact_reach(mutual: bool, node_known: bool) -> &'static str {
    match (mutual, node_known) {
        (true, _) => "connected",
        (false, true) => "sent",
        (false, false) => "waiting_to_reach",
    }
}

/// `true` only when something was heard, long ago. Never having heard from
/// someone is `reach`'s to say, not staleness.
fn is_stale(
    last_heard: Option<chrono::DateTime<chrono::Utc>>,
    now: chrono::DateTime<chrono::Utc>,
) -> bool {
    last_heard.is_some_and(|t| now - t >= chrono::Duration::days(CONTACT_STALE_AFTER_DAYS))
}

/// The newest row held here that the person or one of their devices signed.
pub(crate) async fn last_heard_from(
    engine: &Engine,
    person: &str,
    occurrences: &[String],
) -> Option<chrono::DateTime<chrono::Utc>> {
    use crate::gone::persist::federation::attestation_query::AttestationQuery;
    let dir = engine.federation_directory();
    let mut newest = None;
    for key in std::iter::once(person).chain(occurrences.iter().map(String::as_str)) {
        let one = std::num::NonZeroU32::MIN;
        let page = AttestationQuery::by(key, one)
            .pages()
            .next(&*dir)
            .await
            .ok()
            .flatten();
        let at = page.and_then(|rows| rows.first().map(|a| a.asserted_at));
        newest = newest.max(at);
    }
    newest
}

/// Is `key_id` infrastructure rather than a person's key — a canonical server?
/// Persist's tombstone-aware `is_canonical` (the conferred role), OR the raw
/// directory row naming the `canonical` role: a canonical whose conferral has
/// not landed on this node (Eric's desktop logs "carries the canonical role but
/// is not accord-conferred") is still not a person.
async fn is_infrastructure_subject(engine: &Engine, key_id: &str) -> bool {
    if engine.is_canonical(key_id).await.unwrap_or(false) {
        return true;
    }
    match engine
        .federation_directory()
        .lookup_public_key(key_id)
        .await
    {
        Ok(Some(rec)) => rec
            .identity_type
            .split([',', ' ', '|'])
            .any(|t| t.trim() == "canonical"),
        _ => false,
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
}

#[derive(Debug, Serialize)]
struct AddContactResponse {
    key_id: String,
    /// **How this contact arrived**: `federation` (the directory already knew
    /// them, which means they announced) or `direct` (a code carried their key,
    /// no directory involved).
    ///
    /// A property of the CONTACT, not of any conversation with them. It is the
    /// answer to "did I get this keypair from the federation or directly", and
    /// it is what decides whether reaching them depends on their having
    /// announced. Reported so a client can say which, rather than presenting an
    /// un-announced person as unreachable when they are simply reachable a
    /// different way.
    source: &'static str,
    /// Can this node reach at least one of their nodes RIGHT NOW?
    ///
    /// From edge's `discover`, which is the rung that proves it: `resolve` shows
    /// they own nodes, this shows one answers. `false` is not a failure — a
    /// contact added while their device is off is still a contact, and RNS routes
    /// when it returns — but a client that says "added" without saying this leaves
    /// the user to find out at the first message.
    reachable: bool,
    /// How many of their nodes this node can address right now.
    reachable_nodes: usize,
    /// DEVELOPER text when `reachable_nodes == 0`: whether that is offline or
    /// structural (they have not announced, or WE have not), and what to do.
    /// Not a localized string; `null` when nothing is structurally short.
    #[serde(skip_serializing_if = "Option::is_none")]
    hint: Option<String>,
    /// The `consent:replication:v1` grant row that IS the contact relationship.
    consent_attestation_id: String,
    /// `false` when the standing grant already covered every required prefix —
    /// the true no-op. `true` when a grant row was written, whether it was the
    /// first grant for this peer or a widening one.
    freshly_emitted: bool,
    /// The narrower grant this call superseded, when it widened one (PR #464
    /// P1: an already-peered key holds a `capacity:`/`trace:`-only grant).
    /// `null` on a first grant or a no-op.
    #[serde(skip_serializing_if = "Option::is_none")]
    superseded_attestation_id: Option<String>,
    /// The prefix set the live grant now covers. `chat:` being present is what
    /// makes this contact's messages eligible to replicate to them.
    consent_prefixes: Vec<String>,
    /// The contact's ACTIVE identity occurrences, resolved from the directory.
    occurrence_key_ids: Vec<String>,
    /// The community id a chat with this contact will converge on.
    chat_community_id: String,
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
    add_contact_for_owner(st, owner, req.key_id.trim().to_owned()).await
}

/// The add-contact ladder for an ALREADY-AUTHORIZED owner — the body of
/// `POST /v1/contacts`, and what [`pending_contacts`] re-runs when a v3 code's
/// key body arrives (#777), so the completion is the same code path, not a copy.
async fn add_contact_for_owner(st: ChatState, owner: Owner, key_id: String) -> Response {
    todo!("0.6 rev1: add_contact_for_owner used a substrate API that is gone ([E0599] no associated function or constant named new found for struct PersistLens in the current scope: associated function or constant not )")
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
        "This node wrote that consent before you signed it, so it isn't yours to withdraw here, and the node will not withdraw consent on your behalf. It is still active.",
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

/// `DELETE /v1/contacts/{key_id}` — un-contact a person.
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
    // widest route, and withdrawing is the other half of the same object.
    if let Some(resp) = require_verb(
        &owner,
        crate::auth::gate::CapabilityVerb::Peer,
        "contacts.delegation_denied",
    ) {
        return resp;
    }
    let key_id = key_id.trim().to_owned();
    // Every subject a grant FOR this person may name: the person, and the nodes
    // they are bound to (#472 aims a routable grant at the node).
    let mut subjects = match crate::peer::bound_nodes_of(&st.engine, &key_id).await {
        Ok(n) => n,
        Err(e) => {
            return refuse(
                StatusCode::SERVICE_UNAVAILABLE,
                "contacts.store_unavailable",
                format!("resolve {key_id}'s nodes: {e:#}"),
            )
        }
    };
    direct_contact(&st, &key_id, &[], false, "removed").await;
    subjects.push(key_id.clone());
    let grants =
        match crate::peer::live_consent_grants_for_machine(&st.engine, &owner.node_key_id).await {
            Ok(g) => g,
            Err(e) => {
                return refuse(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "contacts.store_unavailable",
                    format!("consent peer set: {e:#}"),
                )
            }
        };
    let mut seen = std::collections::HashSet::new();
    let naming: Vec<_> = grants
        .into_iter()
        .filter(|g| g.subject_key_ids.iter().any(|s| subjects.contains(s)))
        .filter(|g| seen.insert(g.attestation_id.clone()))
        .collect();
    if naming.is_empty() {
        return refuse(
            StatusCode::NOT_FOUND,
            "contacts.not_a_contact",
            format!("{key_id} is not a contact here — no live consent grant names them"),
        );
    }
    let (mine, machine): (Vec<_>, Vec<_>) = naming
        .into_iter()
        .partition(|g| g.attesting_key_id == owner.key_id);
    if mine.is_empty() {
        return machine_authored_refusal(
            machine.iter().map(|g| g.attestation_id.clone()).collect(),
        );
    }
    let capsule = match withdrawal_pen(&st, &headers, &owner).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let withdrawn = match withdraw_owner_grants(&st, &capsule, &mine).await {
        Ok(w) => w,
        Err(e) => {
            return refuse(
                StatusCode::INTERNAL_SERVER_ERROR,
                "consent.withdraw_failed",
                format!("the withdrawal could not be stored: {e}"),
            )
        }
    };
    // THE WITNESS, read back rather than assumed: persist's own fold.
    let still: Vec<String> =
        match crate::peer::live_consent_grants_for_machine(&st.engine, &owner.node_key_id).await {
            Ok(g) => g
                .into_iter()
                .filter(|g| g.subject_key_ids.iter().any(|s| subjects.contains(s)))
                .map(|g| g.attestation_id)
                .collect(),
            Err(e) => {
                return refuse(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "contacts.store_unavailable",
                    format!("re-read the consent peer set: {e:#}"),
                )
            }
        };
    tracing::info!(
        owner = %owner.key_id,
        contact = %key_id,
        withdrawn = withdrawn.len(),
        remaining = still.len(),
        "contacts: the owner withdrew their consent to a contact (CIRISServer#657)"
    );
    let _ = crate::compose::kick_replication("contacts:remove");
    Json(serde_json::json!({
        "key_id": key_id,
        "withdrawn": withdrawn,
        // Grants still live for this person after the withdrawal: machine-
        // authored provisional rows the owner cannot withdraw here. Empty means
        // the person is no longer a contact.
        "remaining_grants": still,
        "contact": !still.is_empty(),
    }))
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
    let state = ChatState {
        engine,
        user_seed_dir,
        node_signer,
        rooms,
    };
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
        // CALLS (0.6 rev 7): the 0.5.255 member call routes on edge 47.
        .merge(crate::call_routes::routes())
        .with_state(state)
}


/// **Pending v3 contacts (#777).** `POST /v1/contacts` with a code whose key
/// body this node does not hold yet answers 202 `contacts.awaiting_key_body`
/// and queues a Key Pull. Before #777 nothing finished the contact when the
/// body arrived — the person had to paste the code again, while the response
/// said `converges_on_its_own: true`. Now the owner's intent (the pasted code,
/// under the owner authorization of the request that made it) is held here, and
/// a background pass re-runs the SAME add path ([`add_contact_for_owner`]) once
/// the key is in the directory: a match completes the contact (grant emitted,
/// chat opens), a commitment mismatch discards it, and an entry expires after
/// [`PENDING_TTL`]. In memory only: a restart drops pending entries (the
/// person can paste the code again; the log says which were dropped).
pub(crate) mod pending_contacts {
    use super::{add_contact_for_owner, ChatState, Owner};
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};

    /// How long a pending contact waits for its key body.
    pub const PENDING_TTL: Duration = Duration::from_secs(24 * 3600);
    /// How often the pass looks for arrived key bodies.
    pub const PASS_EVERY: Duration = Duration::from_secs(10);
    /// A key still missing after this long is STALLED, and the pass says so
    /// out loud. Two anti-entropy cadences (~30 s each): one for the Pull, one
    /// for slack. The cross-chat stage of 2026-10-25 waited minutes behind
    /// nothing but DEBUG lines on both nodes.
    pub const STALL_AFTER: Duration = Duration::from_secs(60);
    /// How often a stalled key is reported again.
    pub const STALL_REPORT_EVERY: Duration = Duration::from_secs(300);
    /// How long a contact added with no node keeps asking the canonical for
    /// the person's nodes. A brand-new person may not have announced yet.
    pub const CANONICAL_ASK_FOR: Duration = Duration::from_secs(600);
    /// The next pass after a key was asked for: the same 5 s add-device kicks
    /// at, which a fresh node answers in, against the 10 s of [`PASS_EVERY`].
    const AFTER_KEY_PULL: Duration = Duration::from_secs(5);
    /// A contact is hurried this long after it was added, then left to
    /// [`PASS_EVERY`], so a key that never comes cannot go on spending a peer's
    /// lookup quota.
    const HURRY_FOR: Duration = Duration::from_secs(60);
    /// How often a hurried contact's rows are looked for locally. A read of this
    /// node's own store, so it spends nobody's lookup limit, and what it finds
    /// runs the pass at once instead of on its next tick.
    const WATCH_EVERY: Duration = Duration::from_secs(1);
    /// How often one contact's person is asked for their records. A person
    /// Pull costs a responder's lookup limit one per kind (five), so asking for
    /// a person and a node every [`PASS_EVERY`] was 60 a minute: the whole of
    /// the limit, and the next name asked for got an empty answer.
    const RECORDS_EVERY: Duration = Duration::from_secs(30);

    type Key = (String, String);
    type Due = (Key, ChatState, Owner, String, Instant, u32);

    struct Pending {
        st: ChatState,
        owner: Owner,
        key_id: String,
        since: Instant,
        /// How many times the pass re-queued the Pull.
        asked: u32,
        /// When the pass last re-queued it (see [`requeue_backoff`]).
        last_requeue: Option<Instant>,
        last_report: Option<Instant>,
    }

    /// How long the pass waits before re-queuing a key it already asked for:
    /// one pass, then two, four, eight (0.5.249; CIRISEdge#1005). Edge spends
    /// a peer's Key tick on a signer-recovery round whenever a key is queued,
    /// and only the ordinary round offers this node's OWN key. Re-queued every
    /// 10 s pass, while the peer would not answer a node it had not met, a
    /// fresh node's own key never went out: its contacts never resolved and
    /// nobody resolved it (harness/native big_room, 1 node of 3).
    fn requeue_backoff(asked: u32) -> Duration {
        PASS_EVERY * 2u32.pow(asked.min(3))
    }

    fn table() -> &'static Mutex<HashMap<Key, Pending>> {
        static T: OnceLock<Mutex<HashMap<Key, Pending>>> = OnceLock::new();
        T.get_or_init(|| Mutex::new(HashMap::new()))
    }

    /// A contact whose person this node cannot yet resolve to a node: the
    /// contact is added, but its directed grant has nowhere to go until the
    /// person's announced owner-binding (`delegates_to` owner → node) is held
    /// here. Keyed (owner, contact key).
    struct Unresolved {
        st: ChatState,
        owner: Owner,
        /// The nodes the contact code named — pulled by key before the binding.
        code_nodes: Vec<String>,
        since: Instant,
        asked: u32,
        last_report: Option<Instant>,
        records_asked: Option<Instant>,
        /// The code's node keys were all seen held, so the records were re-asked.
        keys_landed: bool,
    }

    fn unresolved() -> &'static Mutex<HashMap<Key, Unresolved>> {
        static T: OnceLock<Mutex<HashMap<Key, Unresolved>>> = OnceLock::new();
        T.get_or_init(|| Mutex::new(HashMap::new()))
    }

    /// The nodes `key_id`'s person announced, as this node holds them.
    async fn nodes_of(st: &ChatState, key_id: &str) -> Vec<String> {
        crate::auth::ownership::announced_nodes_of(&st.engine, key_id)
            .await
            .unwrap_or_default()
    }

    /// Ask every consent peer for every record it holds about `key_id`'s person
    /// (a subject Pull on each subject-pullable plane). The one that matters
    /// here is the person's announced owner-binding: without it a directed
    /// grant naming them has no node to reach. Returns (peers asked, failures).
    async fn pull_person_records(
        st: &ChatState,
        owner: &Owner,
        key_id: &str,
    ) -> (Vec<String>, Vec<String>) {
    todo!("0.6 rev1: pull_person_records used a substrate API that is gone ([E0433] cannot find receive_axis in crate: could not find receive_axis in the crate root)")
}

    /// Hold `pasted` for the owner until `key_id`'s record arrives. Idempotent
    /// per (owner, code): a second paste changes nothing — the clock keeps the
    /// FIRST paste, so a stall report's `waited_secs` is the person's real wait.
    pub(crate) fn record(st: &ChatState, owner: &Owner, pasted: &str, key_id: &str) {
        let k = (owner.key_id.clone(), pasted.to_owned());
        let fresh = {
            let mut t = table().lock().expect("pending contacts lock");
            let fresh = !t.contains_key(&k);
            if fresh {
                t.insert(
                    k,
                    Pending {
                        st: st.clone(),
                        owner: owner.clone(),
                        key_id: key_id.to_owned(),
                        since: Instant::now(),
                        asked: 1,
                        // The add itself queued the Pull.
                        last_requeue: Some(Instant::now()),
                        last_report: None,
                    },
                );
            }
            fresh
        };
        if fresh {
            hurry("contact:key", Instant::now());
            tracing::info!(owner = %owner.key_id, key_id, "contacts: pending — the contact completes when this key's record arrives (no second paste needed)");
        }
        ensure_pass();
    }

    /// Runs the next pass now. A pass asks every peer for several kinds of row,
    /// and a peer's lookup quota is finite, so this is for a new contact or a
    /// key just asked for, never for a shorter period.
    fn wake() -> &'static tokio::sync::Notify {
        static WAKE: OnceLock<tokio::sync::Notify> = OnceLock::new();
        WAKE.get_or_init(tokio::sync::Notify::new)
    }

    /// A subject Pull travels on the next round, and a round may be 30 s off:
    /// run one now and look again shortly.
    fn hurry(why: &'static str, since: Instant) {
        if since.elapsed() >= HURRY_FOR {
            return;
        }
        crate::compose::kick_replication(why);
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async {
                tokio::time::sleep(AFTER_KEY_PULL).await;
                wake().notify_one();
            });
        }
    }

    /// A contact added with no node (a bare fedID) has nothing to pull a node
    /// key for, and an owner-binding that arrives before its node's key is
    /// refused and held back. So ask the canonical which nodes the person
    /// announced and treat them as the code's nodes. An answer of none, or a
    /// canonical too old to serve the read, leaves the mesh path as it was.
    async fn nodes_from_canonical(k: &Key, st: &ChatState, since: Instant) -> Vec<String> {
        if since.elapsed() > CANONICAL_ASK_FOR {
            return Vec::new();
        }
        let nodes = crate::add_device::canonical_nodes_of(&st.engine, &k.1).await;
        if !nodes.is_empty() {
            tracing::info!(key_id = %k.1, nodes = %nodes.join(", "), "contacts: the canonical named the person's nodes; asking for their keys first");
            if let Some(u) = unresolved().lock().expect("lock").get_mut(k) {
                u.code_nodes.clone_from(&nodes);
            }
        }
        nodes
    }

    /// Whether a hurried contact's rows landed since the last look: a pending
    /// key, a code's node keys, or the person's binding. Each runs the pass once.
    async fn something_landed() -> bool {
        let pending: Vec<(ChatState, String)> = {
            let t = table().lock().expect("pending contacts lock");
            t.values()
                .filter(|p| p.since.elapsed() < HURRY_FOR)
                .map(|p| (p.st.clone(), p.key_id.clone()))
                .collect()
        };
        for (st, key_id) in pending {
            let dir = st.engine.federation_directory();
            if matches!(dir.lookup_public_key(&key_id).await, Ok(Some(_))) {
                return true;
            }
        }
        type Waiting = (Key, ChatState, Vec<String>, bool);
        let waiting: Vec<Waiting> = {
            let t = unresolved().lock().expect("unresolved contacts lock");
            t.iter()
                .filter(|(_, u)| u.since.elapsed() < HURRY_FOR)
                .map(|(k, u)| (k.clone(), u.st.clone(), u.code_nodes.clone(), u.keys_landed))
                .collect()
        };
        let mut landed = false;
        for (k, st, code_nodes, keys_landed) in waiting {
            if !nodes_of(&st, &k.1).await.is_empty() {
                landed = true;
                continue;
            }
            if keys_landed || code_nodes.is_empty() {
                continue;
            }
            let dir = st.engine.federation_directory();
            let mut held = true;
            for node in &code_nodes {
                held &= matches!(dir.lookup_public_key(node).await, Ok(Some(_)));
            }
            if held {
                if let Some(u) = unresolved().lock().expect("lock").get_mut(&k) {
                    u.keys_landed = true;
                    u.records_asked = None;
                }
                landed = true;
            }
        }
        landed
    }

    fn any_hurried() -> bool {
        let hurried = |since: Instant| since.elapsed() < HURRY_FOR;
        table()
            .lock()
            .expect("pending contacts lock")
            .values()
            .any(|p| hurried(p.since))
            || unresolved()
                .lock()
                .expect("unresolved contacts lock")
                .values()
                .any(|u| hurried(u.since))
    }

    /// Looks for a hurried contact's rows, and stops when none is left. Bounded by
    /// [`HURRY_FOR`], so it isn't a periodic loop: an idle node runs nothing here.
    fn ensure_watch() {
        static WATCHING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        use std::sync::atomic::Ordering::SeqCst;
        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            return;
        };
        if WATCHING.swap(true, SeqCst) {
            return;
        }
        rt.spawn(async {
            while any_hurried() {
                tokio::time::sleep(WATCH_EVERY).await;
                if something_landed().await {
                    wake().notify_one();
                }
            }
            WATCHING.store(false, SeqCst);
        });
    }

    fn ensure_pass() {
        ensure_watch();
        static STARTED: OnceLock<()> = OnceLock::new();
        if STARTED.set(()).is_err() {
            return;
        }
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async {
                loop {
                    tokio::select! {
                        () = tokio::time::sleep(PASS_EVERY) => {}
                        () = wake().notified() => {}
                    }
                    pass().await;
                }
            });
        }
    }

    /// Re-queue the Key Pull for `key_id` in edge's recovery queue. `false`
    /// when there is no replication runtime or edge refused the name.
    async fn request_key_body(st: &ChatState, key_id: &str) -> bool {
    todo!("0.6 rev1: request_key_body used a substrate API that is gone ([E0599] no associated function or constant named new found for struct PersistLens in the current scope: associated function or constant not )")
}

    /// How long one direct Key Pull waits for its reply. A pass repeats the ask, and
    /// one already in flight answers the repeat.
    const KEY_PULL_REPLY_TIMEOUT: Duration = Duration::from_secs(10);

    /// Ask every consent peer for `key_id`'s Key record NOW, with a subject Pull
    /// on the Key plane. Returns the peers asked and the sends that failed.
    ///
    /// The recovery queue alone starves a pasted contact: each Key round takes ONE
    /// name, names a peer delivered win over unrouted ones, and a contact paste is
    /// unrouted — so on a node whose peers keep delivering rows from signers it has
    /// not met (270 queued on the 2026-10-26 five-platform run) the contact's name
    /// is never reached (tracked: CIRISEdge#904). A subject Pull goes out on its
    /// own, and a peer answers it for any subject on the public Key plane when it
    /// holds the key and shares a trust root with this node. One Key Pull per peer
    /// per pass stays well under a responder's public-lookup limit (60/min).
    async fn pull_key_from_peers(
        st: &ChatState,
        owner: &Owner,
        key_id: &str,
    ) -> (Vec<String>, Vec<String>) {
    todo!("0.6 rev1: pull_key_from_peers used a substrate API that is gone ([E0433] cannot find receive_axis in crate: could not find receive_axis in the crate root)")
}

    /// The STALLED report: every fact this node holds about why a pasted
    /// person's key has not arrived, and where the rest of the evidence is.
    fn report_stall(
        owner: &Owner,
        key_id: &str,
        waited: Duration,
        asked: u32,
        requeued: bool,
        (pulled_from, pull_failed): &(Vec<String>, Vec<String>),
    ) {
    todo!("0.6 rev1: report_stall used a substrate API that is gone ([E0599] no method named bridge found for reference &Arc<ReplicationRuntime> in the current scope: method not found in &Arc<ReplicationRuntim)")
}

    /// Track an added contact until their person resolves to a node here, and
    /// ask for their records now. A no-op when they already resolve.
    pub(crate) async fn track_until_resolved(
        st: &ChatState,
        owner: &Owner,
        key_id: &str,
        code_nodes: &[String],
    ) {
        if !nodes_of(st, key_id).await.is_empty() {
            return;
        }
        let k = (owner.key_id.clone(), key_id.to_owned());
        let fresh = {
            let mut t = unresolved().lock().expect("unresolved contacts lock");
            let fresh = !t.contains_key(&k);
            if fresh {
                t.insert(
                    k,
                    Unresolved {
                        st: st.clone(),
                        owner: owner.clone(),
                        code_nodes: code_nodes.to_vec(),
                        since: Instant::now(),
                        asked: 0,
                        last_report: None,
                        records_asked: None,
                        keys_landed: false,
                    },
                );
            }
            fresh
        };
        if fresh {
            wake().notify_one();
            tracing::info!(owner = %owner.key_id, key_id, "contacts: added, but their person resolves to no node here yet — asking peers for their announced owner-binding until it lands (tracked: CIRISEdge#907)");
        }
        ensure_pass();
    }

    /// One pass over the unresolved contacts: drop the resolved and expired,
    /// re-ask for the rest, and say so out loud when one stalls.
    async fn resolve_pass() {
    todo!("0.6 rev1: resolve_pass used a substrate API that is gone ([E0433] cannot find contact_trace in crate: could not find contact_trace in the crate root)")
}

    /// One pass: complete, discard or expire every pending contact.
    pub(crate) async fn pass() {
        let started = Instant::now();
        // Keys first. Resolving walks every unresolved contact in turn, with HTTP and
        // pulls for each, so a person added after two others waited behind them
        // before their key was even asked for.
        pending_pass().await;
        resolve_pass().await;
        if started.elapsed() >= PASS_EVERY {
            tracing::warn!(
                took_secs = started.elapsed().as_secs(),
                "contacts: a pending pass outran its period, so every contact behind it waited"
            );
        }
    }

    async fn pending_pass() {
        let due: Vec<Due> = {
            let t = table().lock().expect("pending contacts lock");
            t.iter()
                .map(|(k, p)| {
                    (
                        k.clone(),
                        p.st.clone(),
                        p.owner.clone(),
                        p.key_id.clone(),
                        p.since,
                        p.asked,
                    )
                })
                .collect()
        };
        for (k, st, owner, key_id, since, asked) in due {
            if since.elapsed() > PENDING_TTL {
                table().lock().expect("lock").remove(&k);
                tracing::info!(owner = %owner.key_id, key_id, "contacts: pending contact expired — the key never arrived; the person can paste the code again");
                continue;
            }
            let held = matches!(
                st.engine
                    .federation_directory()
                    .lookup_public_key(&key_id)
                    .await,
                Ok(Some(_))
            );
            if !held {
                // Edge's recovery queue REMOVES a name when its Pull is sent, and
                // nothing re-adds it if the reply never lands — so a single lost
                // reply strands the contact until the person pastes again. Re-queue
                // every pass (idempotent: the queue is keyed by name) — backing
                // off once asked, so the peer's ordinary Key round, the one that
                // carries this node's own key, is not starved (CIRISEdge#1005).
                let requeue_due = table().lock().expect("lock").get(&k).is_none_or(|p| {
                    p.last_requeue
                        .is_none_or(|at| at.elapsed() >= requeue_backoff(p.asked))
                });
                let requeued = if requeue_due {
                    let queued = request_key_body(&st, &key_id).await;
                    if let Some(p) = table().lock().expect("lock").get_mut(&k) {
                        p.last_requeue = Some(Instant::now());
                    }
                    hurry("contact:key", since);
                    queued
                } else {
                    false
                };
                let pulled = pull_key_from_peers(&st, &owner, &key_id).await;
                let report = {
                    let mut t = table().lock().expect("lock");
                    t.get_mut(&k).and_then(|p| {
                        if requeued {
                            p.asked += 1;
                        }
                        let due = since.elapsed() >= STALL_AFTER
                            && p.last_report
                                .is_none_or(|at| at.elapsed() >= STALL_REPORT_EVERY);
                        if due {
                            p.last_report = Some(Instant::now());
                        }
                        due.then_some(p.asked)
                    })
                };
                if let Some(asked) = report {
                    report_stall(&owner, &key_id, since.elapsed(), asked, requeued, &pulled);
                }
                continue;
            }
            let resp = add_contact_for_owner(st, owner.clone(), k.1.clone()).await;
            let status = resp.status();
            if status == axum::http::StatusCode::ACCEPTED {
                continue; // still converging (e.g. reachability), keep it
            }
            table().lock().expect("lock").remove(&k);
            if status.is_success() {
                tracing::info!(owner = %owner.key_id, key_id, waited_secs = since.elapsed().as_secs(), asked, "contacts: pending contact COMPLETED — the key arrived and matched the code");
            } else {
                tracing::warn!(owner = %owner.key_id, key_id, status = status.as_u16(), "contacts: pending contact discarded — the add path refused it once the key arrived (see the refusal logged just above)");
            }
        }
    }
}

#[cfg(test)]
mod contact_reach_tests {
    use super::{contact_reach, is_stale, CONTACT_STALE_AFTER_DAYS};

    #[test]
    fn reach_says_how_far_the_add_got() {
        assert_eq!(contact_reach(true, false), "connected");
        assert_eq!(contact_reach(true, true), "connected");
        assert_eq!(contact_reach(false, true), "sent");
        assert_eq!(contact_reach(false, false), "waiting_to_reach");
    }

    #[test]
    fn stale_needs_something_heard_long_ago() {
        let now = chrono::Utc::now();
        let days = |n| chrono::Duration::days(n);
        assert!(!is_stale(None, now), "never heard is reach's to say");
        assert!(!is_stale(
            Some(now - days(CONTACT_STALE_AFTER_DAYS - 1)),
            now
        ));
        assert!(is_stale(Some(now - days(CONTACT_STALE_AFTER_DAYS)), now));
    }
}

