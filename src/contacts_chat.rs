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
    /// This node's content occurrence for its owner is provisioned through
    /// edge's `provision_engine_occurrence`, from the ENGINE (the content-KEM
    /// identity persist mints and seals itself) — nothing about the keystore
    /// is needed here (CIRISServer#596, superseding #590).
    /// The node's owner-seed location — what [`crate::owner_signer_capsule`]
    /// needs to re-open the responsible party's fed-ID under a live owner
    /// session. A chat row is signed by the PERSON, so the route has to be able
    /// to reach their signer; the capsule is the gate that decides whether it may.
    pub(crate) user_seed_dir: std::path::PathBuf,
    /// Live MLS state per room — see [`RoomState`].
    rooms: Arc<tokio::sync::Mutex<std::collections::HashMap<String, RoomState>>>,
    /// THIS NODE's edge signer — the room record's authority.
    ///
    /// Edge's chat surface takes `ciris_edge::identity::LocalSigner`, which is
    /// edge's own type and not persist's; the node's is built once at boot from
    /// the same sealed federation key the Engine holds, plus its ML-DSA-65 half,
    /// because from edge v20.0.0 there is no classical-only signing path
    /// anywhere in the chat plane.
    pub(crate) node_signer: Arc<crate::gone::edge::identity::LocalSigner>,
    /// The live Reticulum transport, when this node has one.
    ///
    /// Only ever used through edge's [`RouteLens`](ciris_edge::contact::RouteLens):
    /// `discover` needs it to answer "is there somewhere to send", which is a
    /// DIFFERENT question from "do they own nodes" and the one a caller acts on.
    /// `None` in-process (a single-node test has no mesh), where discovery is
    /// skipped rather than guessed at.
    routes: Option<Arc<crate::gone::edge::transport::reticulum::ReticulumTransport>>,
    /// CIRISEdge#499 — the scope-address plane, when the operator armed it.
    /// `compose` arms scope-native addressing for this node, which routes every
    /// community-blob fetch through edge's per-scope derived addresses and NEVER
    /// the federation address; edge's contract is that the HOST drives the
    /// lifecycle (install a group when it is ours, advance it on every epoch,
    /// seal on a cadence). Through 0.5.213 nothing here did, so the table held
    /// no room, every holder read `blob_holder_not_in_group`, and no chat body
    /// ever opened on a far node (the ladder's `arrived=0`, CIRISServer#612).
    /// `None` when not armed (HTTP-only, no Reticulum): the router falls back
    /// to the pre-#499 federation address and there is nothing to drive.
    scope_lifecycle: Option<Arc<crate::gone::edge::scope_lifecycle::ScopeLifecycle>>,
}

/// Where a room's MLS handshake has got to on THIS node.
///
/// The room's membership gate is a live `CohortGroup` (edge v25.0.0 deleted `RoomKey`;
/// content is sealed under persist's community DEK), and
/// the group is built by a two-row handshake OVER the room: the joiner publishes
/// a `chat:key_package:v1`, the creator answers with a `chat:welcome:v1`. Which
/// side we are is decided from the two fed-IDs alone — `PairRole::of` is
/// order-free, so neither end has to be told and there is nothing to coordinate.
///
/// It is a state machine and not a single `CohortGroup` because the joiner mints
/// its key material BEFORE the creator's Welcome exists, and the very same
/// material is what `CohortGroup::join` consumes when the Welcome lands. Dropping
/// it between the two requests would mint a second KeyPackage the creator never
/// admitted, and the join would fail against a group that had added the first.
enum RoomState {
    /// Joiner: our KeyPackage is published; this is the material the Welcome
    /// will be joined with.
    AwaitingWelcome(crate::gone::edge::mls::cohort_group::CohortKeyMaterial),
    /// Both roles, once the handshake completes.
    Keyed(Arc<crate::gone::edge::mls::CohortGroup>),
}

/// Put a row and place it in the room — the ONE way this module writes chat.
///
/// Authored `self` and signed at write by the HUMAN, entered over the same bytes
/// with the node's co-scrub, then widened to `community` by the owner's own
/// `supersedes`. Two rows; the peer receives the second. Copied from edge's own
/// `share_in_room` (`src/bin/edge_node.rs`) rather than re-derived, because the
/// ordering — store, then `share` — is what makes the crossing act on bytes that
/// already exist.
pub(crate) async fn share_in_room(
    dir: &dyn crate::gone::persist::federation::FederationDirectory,
    row: Attestation,
    room: &str,
    signers: crate::gone::edge::replication::attestation_bind::Signers<'_>,
) -> Result<String, String> {
    todo!("0.6 rev1: share_in_room used a substrate API that is gone ([E0599] no associated function or constant named community found for struct ScopeRoom in the current scope: associated function or constant )")
}

/// **Place a row in ANY cohort's room** — the one crossing door.
///
/// `share_in_room` above is this with a community room, kept because every
/// chat call site reads better naming the room as a string. The audience comes
/// from the room itself (`ScopeRoom::widen_to`), so a self row crosses
/// `With::MyDevices` and a family row `With::MyFamily` without a second copy of
/// this function deciding that — the mistake this repo has paid for elsewhere
/// (one rule, two spellings, and they fork).
pub(crate) async fn share_in(
    dir: &dyn crate::gone::persist::federation::FederationDirectory,
    row: Attestation,
    room: &crate::gone::edge::scope_room::ScopeRoom,
    signers: crate::gone::edge::replication::attestation_bind::Signers<'_>,
) -> Result<String, String> {
    todo!("0.6 rev1: share_in used a substrate API that is gone ([E0599] the method to_string exists for reference &ScopeRoom, but its trait bounds were not satisfied: method cannot be called on &ScopeRoom)")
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

fn transcript_pending(
    community_id: &str,
    state: RoomHandshake,
    hint: Option<String>,
) -> axum::response::Response {
    todo!("0.6 rev1: transcript_pending used a substrate API that is gone ([E0560] struct contacts_chat::ChatMessage has no field named moderation: contacts_chat::ChatMessage does not have this field)")
}

/// ── THE ROOM'S HANDSHAKE, AS ONE TABLE ──────────────────────────────────────
///
/// A pair room is end-to-end encrypted, so nobody can speak into it until BOTH
/// halves of the MLS handshake exist: the joiner publishes a KeyPackage, the
/// creator answers with a Welcome. Both are ordinary `chat:` rows that have to
/// REPLICATE, so the room spends real time — sometimes minutes — in a state that
/// is neither broken nor ready.
///
/// That state used to reach the user as `503 chat.room_not_keyed_yet`, one
/// sentence for every case, on a surface with no way to say "waiting for Bob".
/// It is a conversation, and a conversation can say what it is doing.
///
/// | state | what is true | who acts next | the user sees |
/// |---|---|---|---|
/// | [`Ready`](RoomHandshake::Ready) | both halves landed; the group key exists | nobody | nothing — messages just work |
/// | [`AwaitingPeer`](RoomHandshake::AwaitingPeer) | we CREATED the room; the peer has never opened it | the peer | "Waiting for them to join this chat" |
/// | [`JoinRequested`](RoomHandshake::JoinRequested) | we are the joiner; our KeyPackage is published | the peer's node | "Request to join chat sent" |
/// | [`NoAuthorSigner`](RoomHandshake::NoAuthorSigner) | no fed-ID in hand to sign the handshake | the caller | "This device can't act as you yet" |
///
/// The roles are not negotiated: `PairRole::of` gives the lexicographically
/// smaller fed-ID the creator's role, so which of the two middle states a node is
/// in is a pure function of the two ids.
///
/// ONE TABLE, THREE CONSUMERS — the log line, the refusal, and the transcript's
/// system note all read [`RoomHandshake::note`]. They said three different things
/// before, and only the log said anything useful.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoomHandshake {
    /// Keyed. Messages send and open.
    Ready,
    /// We are the CREATOR and the joiner's KeyPackage has not arrived.
    AwaitingPeer,
    /// We are the JOINER; our KeyPackage is out and the Welcome has not returned.
    JoinRequested,
    /// No signer to author our half with — a delegate reading, or an owner whose
    /// fed-ID this node cannot open.
    NoAuthorSigner,
}

impl RoomHandshake {
    /// `(reason_id, English)`. The id is what a client localizes; the English is
    /// what it renders until the bundle carries that id (CIRISClient#36).
    ///
    /// These are CHAT-HISTORY notes, not errors: they belong in the transcript
    /// beside the messages, in the same voice, because from the user's side
    /// "waiting for them to join" IS the state of the conversation.
    #[must_use]
    pub fn note(self) -> (&'static str, &'static str) {
        match self {
            Self::Ready => ("chat.state.ready", "End-to-end encrypted."),
            Self::AwaitingPeer => (
                "chat.state.awaiting_peer",
                "Waiting for them to join this chat. They will see your invitation \
                 when their device next syncs, and your messages will send once they do.",
            ),
            Self::JoinRequested => (
                "chat.state.join_requested",
                "Request to join chat sent. Waiting for them to let you in — this \
                 completes on its own once their device answers.",
            ),
            Self::NoAuthorSigner => (
                "chat.state.no_author_signer",
                "This device cannot act as you yet, so it cannot join the chat's key \
                 exchange. Create or unlock your federation ID to continue.",
            ),
        }
    }

    /// Is the room usable?
    #[must_use]
    pub fn is_ready(self) -> bool {
        matches!(self, Self::Ready)
    }

    /// Does this resolve WITHOUT anyone doing anything? Both waiting states do —
    /// which is why they are notes and not errors, and why a client that retries
    /// in a loop is the wrong answer.
    #[must_use]
    pub fn converges_on_its_own(self) -> bool {
        matches!(self, Self::AwaitingPeer | Self::JoinRequested)
    }
}

async fn room_key(
    st: &ChatState,
    me: &str,
    peer: &str,
    author: Option<&crate::gone::edge::identity::LocalSigner>,
) -> Result<RoomHandshake, String> {
    todo!("0.6 rev1: room_key used a substrate API that is gone ([E0061] this function takes 0 arguments but 2 arguments were supplied)")
}

/// The member who CREATES an N-member room's MLS group: the lexicographically
/// smallest ACTIVE founder by the fold, or — for a room whose founders have all
/// gone — the smallest active member. Decided from the directory alone, like
/// `PairRole::of`, so no two nodes disagree about who creates and nobody has to
/// be told.
pub(crate) fn room_creator(
    roster: &[crate::gone::persist::federation::types::CommunityMember],
) -> Option<String> {
    use crate::gone::persist::federation::admission::MEMBER_ROLE_FOUNDER;
    let founders = roster
        .iter()
        .filter(|m| m.role.as_deref() == Some(MEMBER_ROLE_FOUNDER))
        .map(|m| m.key_id.as_str())
        .min();
    founders
        .or_else(|| roster.iter().map(|m| m.key_id.as_str()).min())
        .map(str::to_owned)
}

/// **Advance an N-member room's MLS handshake** (CIRISServer#594) — the room
/// form of [`room_key`], on edge's room-keyed builders (CIRISEdge#656:
/// `key_package_attestation_in`, `welcome_attestation_in`, `welcome_for`,
/// `commit_attestation_in`).
///
/// The creator ([`room_creator`]) builds the group and, on every touch, adds
/// each ACTIVE member (by the fold) whose KeyPackage has arrived — one Welcome
/// per joiner, into the same room, addressed by `welcome_for` — and removes
/// every group member the fold no longer names, carrying each Commit as a row
/// the others apply. Everyone else publishes a KeyPackage once, joins from the
/// Welcome addressed to them, and applies the creator's later commits.
///
/// Unlike the pair room, this is NOT the send gate: the body is sealed under
/// the room's community DEK to the fold, so a member is readable the moment the
/// fold names them. What the group gives an N-member room is its CC 5.4
/// addressing root ([`ensure_room_addresses`]), and a member who has not
/// answered yet must not stop the rest of the room talking.
pub(crate) async fn room_key_room(
    st: &ChatState,
    room: &str,
    me: &str,
    author: Option<&crate::gone::edge::identity::LocalSigner>,
) -> Result<RoomHandshake, String> {
    todo!("0.6 rev1: room_key_room used a substrate API that is gone ([E0599] no associated function or constant named community found for struct ScopeRoom in the current scope: associated function or constant )")
}

// ─── Commits applied locally whose rows did not reach the room ──────────────
//
// `add_member` / `remove_member` advance the local group AND persist it before
// the Commit row is placed. If placing fails, continuing from that epoch
// publishes a later Commit the members cannot apply, because they never saw
// the one before it (Codex, #689). So an unplaced Commit is kept, in order, and
// placed again FIRST on the next pass; no new Commit is made until it lands.
//
// IN MEMORY ONLY, deliberately. A crash between edge persisting the epoch and
// this queue is a window only the substrate can close (edge persists inside
// `add_member` / `remove_member`, before the Commit reaches the host); the ask
// is CIRISEdge#697, an outbox kept with the snapshot. When it lands, this
// queue is deleted in favour of it.

fn unplaced_commits() -> &'static std::sync::Mutex<HashMap<String, Vec<Attestation>>> {
    static U: std::sync::OnceLock<std::sync::Mutex<HashMap<String, Vec<Attestation>>>> =
        std::sync::OnceLock::new();
    U.get_or_init(Default::default)
}

fn unplaced_key(node: &str, room: &str) -> String {
    format!("{node}\u{1f}{room}")
}

fn keep_unplaced(node: &str, room: &str, row: Attestation) {
    if let Ok(mut u) = unplaced_commits().lock() {
        u.entry(unplaced_key(node, room)).or_default().push(row);
    }
}

/// Place `row` (a Commit); if it does not land, keep it for the next pass.
async fn place_commit(
    st: &ChatState,
    room: &str,
    scope_room: &crate::gone::edge::scope_room::ScopeRoom,
    row: Attestation,
    author: &crate::gone::edge::identity::LocalSigner,
) -> Result<(), String> {
    todo!("0.6 rev1: place_commit used a substrate API that is gone ([E0560] struct attestation_bind::Signers has no field named node: attestation_bind::Signers does not have this field)")
}

/// Place every Commit an earlier pass could not, oldest first. `Err` while any
/// is still unplaced: the caller makes no new Commit on top of it.
async fn place_unplaced(
    st: &ChatState,
    room: &str,
    scope_room: &crate::gone::edge::scope_room::ScopeRoom,
    author: &crate::gone::edge::identity::LocalSigner,
) -> Result<(), String> {
    todo!("0.6 rev1: place_unplaced used a substrate API that is gone ([E0609] no field key_id on type Arc<edge::identity::LocalSigner>: unknown field)")
}

/// Whether `member` holds a Welcome for its CURRENT add, from any of `from`
/// (Codex, #689). Existence is not enough: a device removed and re-added keeps
/// its old Welcome row, and a crash after the new add but before its Welcome
/// would read as welcomed. A Welcome counts only if it was placed at or after
/// the member's persisted add instant (`member_added_at`, the add's claim).
///
/// STOPGAP: edge's `welcome_for` returns no row instant and keeps its recipient
/// field private, so this reads the rows itself with that field's literal.
/// Delete it when edge returns the instant (CIRISEdge#696).
pub(crate) async fn welcomed_for_current_add(
    dir: &dyn crate::gone::persist::federation::FederationDirectory,
    from: &[String],
    room: &str,
    member: &str,
    group: &crate::gone::edge::mls::CohortGroup,
) -> Result<bool, String> {
    todo!("0.6 rev1: welcomed_for_current_add used a substrate API that is gone ([E0599] no method named member_added_at found for reference &mls::CohortGroup in the current scope: method not found in &mls::CohortGroup)")
}

/// The creator's half of an N-member room: make the MLS group's members equal
/// the fold. Adds every active member whose KeyPackage has arrived (a Welcome
/// addressed to them + the Commit for everyone already in), removes every
/// group member the fold no longer names (a Commit). Members whose KeyPackage
/// has not arrived are simply not added yet — the next touch picks them up.
async fn reconcile_room_group(
    st: &ChatState,
    room: &str,
    scope_room: &crate::gone::edge::scope_room::ScopeRoom,
    roster: &[crate::gone::persist::federation::types::CommunityMember],
    group: &crate::gone::edge::mls::CohortGroup,
    author: &crate::gone::edge::identity::LocalSigner,
) -> Result<(), String> {
    todo!("0.6 rev1: reconcile_room_group used a substrate API that is gone ([E0560] struct attestation_bind::Signers has no field named node: attestation_bind::Signers does not have this field)")
}

/// A joiner's half after the Welcome: apply every Commit the creator placed in
/// the room. Best-effort and idempotent (edge reads already-applied rows as
/// `other`); a contest this node cannot resolve is logged, never fatal — the
/// room's content does not depend on it.
///
/// **Re-proposals are carried** (CIRISServer#602). When the creator's commit
/// wins a contest against one of this node's own, edge rolls this node back,
/// applies the winner and RE-ISSUES the lost commits against the winner's line
/// (`AppliedCommits::reproposed`, `must_use`: "MUST be emitted as rows and
/// shared"). Dropping them left the re-proposals existing nowhere but here —
/// this node one epoch ahead of every peer, on a line nobody else can follow.
/// Each is carried exactly as edge's own driver does it: a
/// `commit_attestation_in` row authored by this node's author (the claim's
/// committer), placed in the room with [`share_in`].
async fn apply_creator_commits(
    st: &ChatState,
    room: &str,
    scope_room: &crate::gone::edge::scope_room::ScopeRoom,
    creator: &str,
    group: &crate::gone::edge::mls::CohortGroup,
    author: Option<&crate::gone::edge::identity::LocalSigner>,
) {
    todo!("0.6 rev1: apply_creator_commits used a substrate API that is gone ([E0061] this function takes 0 arguments but 4 arguments were supplied)")
}

/// What [`carry_reproposals`] did — every re-proposal is accounted for in
/// exactly one of these, never collapsed into a count that hides the loss.
#[derive(Debug, Default)]
pub(crate) struct CarriedReproposals {
    /// Row ids placed in the room, in re-proposal order.
    pub(crate) placed: Vec<String>,
    /// `epoch: error` for each re-proposal whose row could not be built or
    /// placed.
    pub(crate) failed: Vec<String>,
    /// Re-proposals dropped because this node had no author signer to carry
    /// them as (the row's author MUST be the claim's committer).
    pub(crate) no_author: usize,
    /// Re-proposals that carried a Welcome. The commit row is placed; the
    /// Welcome is NOT — `CohortCommit` does not name its joiner, and a joiner
    /// reads its Welcome from the room's CREATOR only (`welcome_for`), which
    /// this node is not. The creator's next reconcile re-adds anyone missing.
    pub(crate) welcome_not_carried: usize,
}

impl CarriedReproposals {
    fn log(&self, room: &str) {
        if self.failed.is_empty() && self.no_author == 0 && self.welcome_not_carried == 0 {
            if !self.placed.is_empty() {
                tracing::info!(
                    room = %room,
                    placed = self.placed.len(),
                    "chat: N-member room — this node lost a commit contest; its re-proposals \
                     were carried as rows against the winner's line (history: CIRISEdge#604)"
                );
            }
            return;
        }
        tracing::warn!(
            room = %room,
            placed = self.placed.len(),
            failed = ?self.failed,
            no_author = self.no_author,
            welcome_not_carried = self.welcome_not_carried,
            "chat: N-member room — a re-proposal after a lost commit contest was NOT fully \
             carried; this node's epoch runs ahead of its peers on a line only it holds \
             until a later commit resolves it (tracked: CIRISServer#602)"
        );
    }
}

/// **Carry a lost contest's re-proposals as rows** (CIRISServer#602) — each a
/// [`ciris_edge::chat::commit_attestation_in`] row authored by `author`, handed
/// to `place` (production: [`share_in`] into the room). Edge's contract for
/// `AppliedCommits::reproposed`, done the way edge's own driver does it.
async fn carry_reproposals<F, Fut>(
    room: &str,
    author: Option<&crate::gone::edge::identity::LocalSigner>,
    reproposed: Vec<crate::gone::edge::mls::CohortCommit>,
    mut place: F,
) -> CarriedReproposals
where
    F: FnMut(Attestation) -> Fut,
    Fut: std::future::Future<Output = Result<String, String>>,
{
    todo!("0.6 rev1: carry_reproposals used a substrate API that is gone ([E0599] no method named welcome found for reference &mls::CohortCommit in the current scope: method not found in &mls::CohortCommit)")
}

/// CIRISEdge#499 — install (or advance) this room in the scope-address table.
///
/// The host's half of the scope-native plane: compose ARMS scope-native
/// addressing, and arming is not driving. Edge owns the table; the host owns
/// three verbs — install a group when it becomes ours, advance it on every
/// epoch, seal on a cadence (`scope_seal` in compose). Through 0.5.213 none
/// of them ran, so every community blob was unroutable
/// (`blob_holder_not_in_group`) and no chat body ever opened on a far node.
///
/// The roster names PERSONS (the owners' fed-IDs — a chat is between people);
/// the table's members are NODES (the lifecycle requires this node's own key,
/// the blob router looks a holder up by the node that signed its
/// `holds_bytes` claim, a derived destination is something a node listens
/// on). Edge v26.2.0's `snapshot_for_nodes` walks person → nodes through the
/// contact ladder's one resolution and reports what it could not resolve
/// yet, so a member whose announce has not landed is named here and picked
/// up by the next call (every `room_key` on a keyed room re-enters this and
/// advances when the epoch or the member set moved).
///
/// Never fatal: the room is keyed either way, and a body that cannot be
/// fetched says so as `unopened_reason` with the router's refusal by name.
///
/// # What this does NOT cover yet (CIRISServer#623)
///
/// The only caller is `room_key`, so an address is installed when an HTTP chat
/// op for that conversation reaches this node — and nothing installs one at
/// boot. After a restart both the `rooms` map and edge's lifecycle are empty,
/// so a holder is not listening on any room's derived address until someone
/// LOCALLY revisits that conversation. A headless holder (a relay, a node whose
/// person is not in the app) never does, and stays unroutable for those rooms
/// while looking healthy from here: it holds the bytes, its peers are
/// reachable, and the symptom lands on the other node as a fetch that finds no
/// holder. The fix is a boot-time rehydration pass, which wants a ladder run
/// that actually restarts a node.
async fn ensure_room_addresses(st: &ChatState, room: &str, group: &crate::gone::edge::mls::CohortGroup) {
    todo!("0.6 rev1: ensure_room_addresses used a substrate API that is gone ([E0599] no associated function or constant named new found for struct PersistLens in the current scope: associated function or constant not )")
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

#[derive(Debug, Deserialize)]
struct StartChatRequest {
    /// The contact to chat with.
    key_id: String,
}

#[derive(Debug, Serialize)]
struct StartChatResponse {
    community_id: String,
    community_name: String,
    member_key_ids: Vec<String>,
    /// The visibility tier the chat's messages are placed at — always
    /// `community`. Named in the response so a client never has to infer it.
    cohort_scope: &'static str,
    /// `false` when the community already existed (the call is idempotent).
    freshly_created: bool,
}

/// Make sure THIS NODE holds a content-KEM occurrence for `owner_key_id`, so
/// that a chat body sealed anywhere in the mesh has a wrap target this process
/// can open. Idempotent; called at every owner-facing chat door rather than
/// only when a room is created, because three rooms reach the send path
/// without ever passing through `start_chat` on this node:
///
///   * a room created under edge v23, reopened after the upgrade — `start_chat`
///     takes the existing-community return before it would provision;
///   * a room the CONTACT started, which arrives here by replication;
///   * a room whose first `start_chat` warned-and-continued after the
///     community row was already written.
///
/// **The keys are the ENGINE's, not the keystore's** (CIRISServer#596,
/// superseding #590). 0.5.207 registered this occurrence with pubkeys
/// HKDF-derived from the node's sealed seed (`SelfEncKeys`). persist's read
/// door unwraps a grant with `load_content_kem_private_halves()` — the
/// content-KEM identity persist mints and seals itself on first use
/// (CIRISPersist#848) — and knows nothing of `SelfEncKeys`. So the cascade
/// wrapped to keys nobody held: `granted` was non-empty, and nothing opened,
/// the author included. Edge's `provision_engine_occurrence` does the whole
/// job with the right keys: registers `engine.local_derived_key_id()` as a
/// node key if absent, makes it an occurrence of the owner carrying the
/// content-KEM pubkeys, and PUBLISHES it through persist's gated door (§20.3)
/// so it rides the signed occurrence plane — which requires a live owner
/// binding naming the node key (§20.2; ours does by construction,
/// `cfg.key_id == local_derived_key_id()`, and every chat door checks
/// `require_owner_bound` before reaching here).
///
/// The node's SELF-occurrence (identity = node key), published at boot by
/// compose with `SelfEncKeys` pubkeys, is a different row for a different
/// reader — edge's occurrence KEX, which decrypts with
/// `SelfEncKeys::kex_respond` — and is correct as it is.
///
/// A failure here is NOT fatal to starting a chat: it is reported, and the
/// send door refuses later with a message naming the cause, which is a better
/// place to fail than a half-built room.
pub(crate) async fn ensure_owner_content_occurrence(st: &ChatState, owner_key_id: &str) {
    match crate::backend::provision_engine_occurrence(&st.engine, owner_key_id).await {
        Ok((me, how)) => tracing::debug!(
            identity = %owner_key_id,
            occurrence = %me,
            how,
            "content-KEM occurrence ensured — chat bodies can be sealed to this reader"
        ),
        Err(e) => tracing::warn!(
            error = %e,
            identity = %owner_key_id,
            "content occurrence NOT provisioned — chat sends will refuse until it is"
        ),
    }
}

/// `POST /v1/chat` — get-or-create the two-member community for
/// `(owner, contact)`.
///
/// Convergent by construction: the id is derived ([`pair_community_key_id`]) and
/// the roster content is derived (sorted members, `founded_at` = the later of
/// the two key records' `valid_from`), so both ends author the same row from
/// public inputs. Idempotent by lookup: persist's `put_community` is a plain
/// INSERT that errors on a PK collision, so the existing row is returned rather
/// than re-authored.
async fn start_chat(
    State(st): State<ChatState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    todo!("0.6 rev1: start_chat used a substrate API that is gone ([E0433] cannot find contact_trace in crate: could not find contact_trace in the crate root)")
}

/// **Advance a pair room's two-step join on a read** — the joiner accepts a
/// held invitation it asked for; the creator seats a held acceptance with the
/// person's own pen. Both are the same edge calls `POST /v1/chat` makes; this
/// runs them when the person is LOOKING at the room, so the join completes as
/// soon as the other side's row arrives instead of on the next sweep. Every
/// failure is logged and left for the next read: a read never fails on it.
async fn advance_pair_join(st: &ChatState, headers: &HeaderMap, owner: &Owner, room: &str) {
    todo!("0.6 rev1: advance_pair_join used a substrate API that is gone ([E0599] no associated function or constant named Community found for struct GroupScope in the current scope: associated function or constant)")
}

/// Whether `key_id` holds an active seat in `community_id`, by the FOLD (the
/// active roster), never the record. A read failure is "not seated", which
/// answers the pre-seat state rather than claiming a seat.
async fn seated_in(
    directory: &dyn crate::gone::persist::federation::FederationDirectory,
    community_id: &str,
    key_id: &str,
) -> bool {
    let Ok(Some(record)) = directory.lookup_community(community_id).await else {
        return false;
    };
    active_roster(directory, &record)
        .await
        .is_ok_and(|r| r.iter().any(|m| m.key_id == key_id))
}

/// The pair room is open: both people are active founders.
const PAIR_STATE_OPEN: &str = "open";
/// This side opened it and invited the other person; they have not accepted.
const PAIR_STATE_INVITED: &str = "invited";
/// The invitation is accepted; the opener's node has not seated the joiner yet
/// (on the joiner's side: always, until the widening replicates back).
const PAIR_STATE_ACCEPTED: &str = "accepted";
/// The other person opened the room, and their invitation has not reached this
/// node yet. Nothing to accept; call again when it arrives.
const PAIR_STATE_AWAITING_INVITATION: &str = "awaiting_invitation";

/// `POST /v1/chat`'s answer: the room as the FOLD sees it now, plus where the
/// two-step join stands (`state`, and the invitation's id when there is one).
/// 200 in every state — the route has always been idempotent, and a client
/// tells the states apart by `state` (and by `member_key_ids`, which lists
/// only the active members).
async fn pair_room_response(
    st: &ChatState,
    community_id: &str,
    pair_members: &[String],
    freshly_created: bool,
    state: &'static str,
    proposal_id: Option<String>,
) -> Response {
    let directory = st.engine.federation_directory();
    let (name, mut members) = match directory.lookup_community(community_id).await {
        Ok(Some(c)) => {
            let roster: Vec<String> = active_roster(&*directory, &c)
                .await
                .map(|r| r.into_iter().map(|m| m.key_id).collect())
                .unwrap_or_default();
            (c.community_name, roster)
        }
        // The joiner's side before the record has replicated: the name is the
        // sorted pair, the same string edge signs into the record.
        _ => (pair_members.join(" <-> "), Vec::new()),
    };
    members.sort();
    let mut body = serde_json::to_value(StartChatResponse {
        community_id: community_id.to_owned(),
        community_name: name,
        member_key_ids: members,
        cohort_scope: cohort_scope::COMMUNITY,
        freshly_created,
    })
    .unwrap_or_default();
    if let Some(obj) = body.as_object_mut() {
        obj.insert("state".into(), serde_json::json!(state));
        obj.insert("proposal_id".into(), serde_json::json!(proposal_id));
    }
    (StatusCode::OK, Json(body)).into_response()
}

// ─── The message row ────────────────────────────────────────────────────────

/// Every word a transcript row's `unopened_reason` can carry (CIRISServer#602):
/// edge's `UnopenedReason::kind()` labels, verbatim. The four the drive also
/// reports (`not_fetched`, `not_granted`, `evicted`, `seal_mismatch`) are the
/// SAME words there for the same facts (`drive::BYTE_STATES`); a test pins that
/// every edge arm lands in this list, so an arm edge adds cannot reach a client
/// as a word nobody documented.
pub const UNOPENED_REASONS: &[&str] = &[
    "not_fetched",
    "not_granted",
    "awaiting_key",
    "evicted",
    "withdrawn",
    "seal_mismatch",
    "malformed_row",
    "not_text",
    "substrate",
    UNOPENED_WITHHELD,
    UNOPENED_TAKEN_DOWN,
];

/// A message whose body a moderator of the room took down (CC 4.5.3;
/// [`crate::room_takedown`]). The server's word: the bytes are withheld by
/// every holder and nothing reveals them; the row stays.
const UNOPENED_TAKEN_DOWN: &str = "taken_down";

/// A message a moderator of the room flagged, withheld until the viewer
/// reveals it ([`crate::room_moderation`]). The server's word, not edge's: the
/// body opened fine; the room decided this viewer must choose to see it.
const UNOPENED_WITHHELD: &str = "withheld_by_moderation";

/// How far back an edit chain is walked for a flag on an earlier version.
const MAX_EDIT_CHAIN: usize = 32;

/// A row still pointing at unfetched blob-store content after the read: edge's
/// own word for "not held here yet".
const UNOPENED_POINTER: &str = "not_fetched";

/// Edge's typed reason → `(token, detail)`: the token from `kind()` (the arm's
/// stable label), the detail the substrate's own sentence. Never the `Display`
/// rendering, which is the two glued together for a log line.
fn unopened_token(reason: &crate::gone::edge::chat::UnopenedReason) -> (&'static str, String) {
    todo!("0.6 rev1: unopened_token used a substrate API that is gone ([E0599] no method named kind found for reference &UnopenedReason in the current scope: method not found in &UnopenedReason)")
}

/// One chat message, projected for the client with its CEG identity intact.
///
/// This is deliberately NOT a bespoke `{from, text, at}` shape. The client
/// renders each message with the SAME hamburger component it uses on every other
/// attestation card, and that component needs the object's CEG identity —
/// `attestation_id` (what Supersede / Withdraw / Recant target),
/// `attesting_key_id` (who may), `cohort_scope` (who can see it), and the folded
/// `status`. A message shape that hid those would be a second, weaker object
/// model for rows that are ordinary attestations.
#[derive(Debug, Serialize)]
struct ChatMessage {
    attestation_id: String,
    attesting_key_id: String,
    attested_key_id: String,
    attestation_type: String,
    subject_key_ids: Vec<String>,
    cohort_scope: String,
    community_id: String,
    /// `live` | `superseded` | `withdrawn` | `recanted` — the SAME vocabulary
    /// `memory_api`'s CEG projection uses, so one hamburger drives both.
    status: &'static str,
    /// The composer row that produced a non-`live` status, when there is one.
    #[serde(skip_serializing_if = "Option::is_none")]
    status_attestation_id: Option<String>,
    /// The reason code the author gave on a `withdrawn` / `recanted` status:
    /// one of edge's [`ciris_edge::chat::ComposerReason`] codes, verbatim.
    /// A composer sits at the room's scope, plaintext to every holder, which is
    /// why it is a code and never free text.
    #[serde(skip_serializing_if = "Option::is_none")]
    status_reason_code: Option<String>,
    /// The row this one REVISES, when it is an edit: the author's `supersedes`
    /// of their own message, carrying a new body. The transcript shows the
    /// head of an edit chain only; `GET …/messages/{id}/history` walks it.
    #[serde(skip_serializing_if = "Option::is_none")]
    edits: Option<String>,
    /// The room file this message carries, by its attestation id
    /// (`attachment_attestation_id` on the send; edge's
    /// `chat_message_attachment_in`). The body is its caption. Fetch it from
    /// the room's drive (`GET /v1/files/{id}?cohort=community&room_id=…`); an
    /// edit keeps it.
    #[serde(skip_serializing_if = "Option::is_none")]
    attachment: Option<String>,
    /// **What THIS viewer may do to THIS row**: any of `supersede`, `withdraw`,
    /// `recant`, as the node judges it. Only the author, only while the row is
    /// live, and never a delegate (authoring is never delegable). Always
    /// present, so an absent field means a node that predates the routes.
    viewer_ops: Vec<&'static str>,
    /// `None` when the row could not be opened — see `unopened_reason`. A
    /// message that cannot be read is NOT the same as one that says nothing, and
    /// collapsing them onto `""` would render a locked row as an empty bubble.
    #[serde(skip_serializing_if = "Option::is_none")]
    body: Option<String>,
    /// Why the body did not open, as a TOKEN: one of [`UNOPENED_REASONS`],
    /// straight from edge's `UnopenedReason::kind()` (CIRISServer#602) — the
    /// same words the drive uses for the same facts. It was edge's `Display`
    /// text (`"not_fetched: <sentence>"`), so a client had to parse a sentence
    /// to branch, and a reword upstream would silently move a row between
    /// states. Branch on this; show [`Self::unopened_detail`].
    #[serde(skip_serializing_if = "Option::is_none")]
    unopened_reason: Option<&'static str>,
    /// The substrate's own sentence for [`Self::unopened_reason`] — for a human
    /// or a log, never for branching.
    #[serde(skip_serializing_if = "Option::is_none")]
    unopened_detail: Option<String>,
    /// Always [`DEFAULT_CONTENT_TYPE`]. Edge's `ChatMessage` does not model a
    /// content type because the sealed community tier carries text and nothing
    /// else — `chat_message_attestation` takes a `&str` body — and `send_message`
    /// refuses anything else outright. It is still reported, because dropping a
    /// field every existing client reads would be an API break to say something
    /// the API already guarantees.
    content_type: &'static str,
    /// RFC3339. The transcript is ordered by this, ascending.
    asserted_at: String,
    /// **WHO WROTE IT**, from `ChatMessage::author_key_id` — edge's own answer.
    ///
    /// In v20.0.0 that field could not be trusted: it read the envelope's
    /// `on_behalf_of_key_id` and fell back to the attester only when the member
    /// was absent, so a member of the room — who signs its own envelope — could
    /// name ANY key there, including this node's owner, and the row rendered as
    /// the owner's own words with `mine: true`. Edge sealed the body to
    /// `attesting_key_id` while attributing the text to the claim, so the two
    /// disagreed by construction. This projected `attesting_key_id` directly to
    /// stay out of the way of it (CIRISEdge#564).
    ///
    /// v20.1.0 closed it at the source: `from_row` no longer reads authorship
    /// out of any envelope member, the raw value is surfaced as
    /// `on_behalf_of_claim` — plainly a claim — and ONLY `messages_in_room`
    /// promotes it, after `owner_of(attester)` proves a live owner binding backs
    /// it. So the field is the attester unless a node is legitimately speaking
    /// for its own owner, and reading it is once again the right thing.
    ///
    /// We do not call `messages_in_room` itself: it drops every row referenced
    /// by another, which is right for a plain transcript but would silently
    /// DELETE a withdrawn message instead of rendering it as `withdrawn`, and
    /// this surface reports a status with the same vocabulary `memory_api`'s CEG
    /// projection uses. The promotion that helper performs is therefore not
    /// applied here — a node-attested row is attributed to the node.
    author: String,
    /// `true` when this node's owner is the AUTHOR (same source as `author`).
    ///
    /// Kept, and it is exactly `relation == "self"`. Viewer-DEPENDENT, like
    /// `relation`: the row it describes is replicated byte-identically to every
    /// member, and this field is this node's reading of it.
    mine: bool,
    /// `message` | `system` | `error` — see [`EntryKind`]. Viewer-independent.
    kind: &'static str,
    /// What the author IS: `person` | `agent` | `node` | `other` | `unknown`.
    /// Viewer-independent, and the field a channel needs in order to draw an
    /// agent differently from the human who owns it.
    author_kind: &'static str,
    /// The author's relationship to THIS node's owner: `self` | `own_agent` |
    /// `other` | `none`. Viewer-DEPENDENT and derived — a convenience so a client
    /// need not walk ownership itself, never a property of the row.
    relation: &'static str,
    /// The author's role ON THE ROSTER, verbatim: `founder` | `member` |
    /// operator-defined. Viewer-independent, and **not** the moderation signal —
    /// see `author_duties`. Passed through rather than interpreted, because
    /// persist documents the vocabulary as open.
    #[serde(skip_serializing_if = "Option::is_none")]
    author_role: Option<String>,
    /// **The moderation signal**: which duties this author actually holds in
    /// THIS community — any of `moderate` / `takedown` / `review`.
    ///
    /// Moderation is a delegable DUTY, not a role (CC §4.5.x; `FSD/
    /// MODERATION_CHILD_SAFETY.md` says so in its first line). A founder or
    /// steward appoints a moderator by authoring a scoped `delegates_to`, and
    /// §11.11 merit auto-promotion emits that same shape — so a member with no
    /// special roster role can hold real moderation authority, and reading
    /// `author_role == "founder"` would show them as an ordinary member while
    /// they moderate.
    ///
    /// Answered by persist's `admission::is_named_moderator`, which is the CC
    /// 4.5.4 predicate: a live scope-bearing chain from a STEWARD-BOUND member of
    /// the community's authority set, with ⊆-attenuation, `sub_delegation`-gated
    /// deputization, depth ≤ 5, and no `withdraws`-revoked edge — fail-closed on
    /// anything it cannot establish. Not a walk this module could reproduce, and
    /// not one it should: `src/safety/named.rs` composes the same predicate, and
    /// two answers to "may they moderate" is the disagreement that matters.
    ///
    /// A founder is admitted zero-hop, so a pair room's two members both come
    /// back with the full set.
    author_duties: Vec<&'static str>,
    /// For `system` and `error` entries: the localization key naming WHICH note
    /// this is. A client looks it up; `body` carries the English fallback so a
    /// bundle that has not caught up yet renders a sentence rather than a blank.
    #[serde(skip_serializing_if = "Option::is_none")]
    message_id: Option<&'static str>,
}

/// ONE id, ONE sentence. Two sites refuse with `chat.not_a_pair_room`, and they
/// had drifted into two different English texts — which means at least one
/// endpoint renders a sentence it does not say in every language that bundle
/// covers. `tools/check_server_localization.py`'s `server-id-single-valued`
/// check is what caught it; a shared const is what stops it recurring, since a
/// second copy cannot drift from a name.
const NOT_A_PAIR_ROOM: &str =
    "this room has no second member — a pair chat addresses exactly one other person";

/// The revisions an author may make to a live message of theirs, in the order a
/// client offers them (`viewer_ops`).
const REVISION_OPS: &[&str] = &["supersede", "withdraw", "recant"];

/// A row that changes another row's standing: a `supersedes` / `withdraws` /
/// `recants` that is NOT a placement widening (a widening is how a row reached
/// the room, not a change to it).
fn is_revision(row: &Attestation) -> bool {
    precedence::is_structural_composer(&row.attestation_type)
        && !crate::attest::is_placement_widening(row)
}

/// The `live`/`superseded`/`withdrawn`/`recanted` token for a composer type.
fn status_token(attestation_type_str: &str) -> &'static str {
    match attestation_type_str {
        attestation_type::RECANTS => "recanted",
        attestation_type::WITHDRAWS => "withdrawn",
        attestation_type::SUPERSEDES => "superseded",
        _ => "live",
    }
}

/// Fold the structural composers targeting `message_id` into one status.
///
/// Per CEG §6.1 rule 4 cross-attester chains are evaluated INDEPENDENTLY, so the
/// rows are grouped by attester and `precedence_winner` picks each group's
/// winner; the reported status is the highest-ranked winner across groups.
/// `composer_rank` is persist's — the rank order (recants > withdraws >
/// supersedes) is not restated here.
fn fold_status<'a>(composers: Option<&'a Vec<&'a Attestation>>) -> (&'static str, Option<String>) {
    let Some(composers) = composers else {
        return ("live", None);
    };
    let mut by_attester: HashMap<&str, Vec<&Attestation>> = HashMap::new();
    for c in composers {
        by_attester
            .entry(c.attesting_key_id.as_str())
            .or_default()
            .push(c);
    }
    let mut best: Option<&Attestation> = None;
    for group in by_attester.values() {
        let Some(winner) = precedence::precedence_winner(group) else {
            continue;
        };
        let better = match best {
            None => true,
            Some(b) => {
                precedence::composer_rank(&winner.attestation_type)
                    > precedence::composer_rank(&b.attestation_type)
            }
        };
        if better {
            best = Some(winner);
        }
    }
    match best {
        Some(w) => (
            status_token(&w.attestation_type),
            Some(w.attestation_id.clone()),
        ),
        None => ("live", None),
    }
}

// ─── POST /v1/chat/{community_id}/messages ──────────────────────────────────

#[derive(Debug, Deserialize)]
struct SendMessageRequest {
    #[serde(default)]
    body: String,
    /// A file already in this room, sent as a message; `body` is its caption
    /// and may be empty.
    #[serde(default)]
    attachment_attestation_id: Option<String>,
    #[serde(default)]
    content_type: Option<String>,
}

/// Resolve the caller's substrate-built scope. `build_caller_admission` is the
/// SOLE constructor for a `CallerAdmission` (AV-44) — the admission set is
/// resolved from the directory, never asserted by the caller.
async fn caller_scope(engine: &Engine, identity_key_id: &str) -> Result<CallerScope, String> {
    let admission =
        crate::gone::persist::scope::build_caller_admission(engine, &identity_key_id.to_owned())
            .await
            .map_err(|e| e.to_string())?;
    Ok(CallerScope::Authenticated { admission })
}

/// The membership question, asked of persist's own §4.3 predicate.
async fn require_member(st: &ChatState, owner: &Owner, community_id: &str) -> Result<(), Response> {
    let directory = st.engine.federation_directory();
    match directory.lookup_community(community_id).await {
        Ok(Some(_)) => {}
        Ok(None) => {
            return Err(refuse(
                StatusCode::NOT_FOUND,
                "chat.unknown_community",
                format!("no community {community_id:?} on this node"),
            ))
        }
        Err(e) => {
            return Err(refuse(
                StatusCode::SERVICE_UNAVAILABLE,
                "chat.store_unavailable",
                format!("lookup_community: {e}"),
            ))
        }
    }
    let scope = caller_scope(&st.engine, &owner.key_id).await.map_err(|e| {
        refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "chat.store_unavailable",
            format!("build_caller_admission: {e}"),
        )
    })?;
    // persist v47 (#893/#897): the targeted arms compare the ROW's room
    // (`cohort_target`) against the caller's rooms; `target` is the self arm's.
    if !scope.admits(
        cohort_scope::COMMUNITY,
        &owner.key_id,
        Some(community_id),
        None,
    ) {
        // The contextual-integrity line. Owning the node is not membership in
        // the cohort, and the tier means nothing if this arm is skipped.
        return Err(refuse(
            StatusCode::FORBIDDEN,
            "chat.not_a_member",
            format!(
                "{:?} is not an active member of community {community_id:?} — \
                 community-scoped content is cohort-filtered, not owner-readable",
                owner.key_id
            ),
        ));
    }
    Ok(())
}

/// `POST /v1/chat/{community_id}/messages` — send.
///
/// The row: a `scores` attestation on `chat:message:v1`, authored by the OWNER's
/// identity key (the human wrote it, not the box), placed at the `community`
/// tier. `attested_key_id` and `subject_key_ids` name the producer and nobody
/// else — persist's `check_promotion_cohort_standing` refuses any other shape at
/// this tier (see the module docs).
async fn send_message(
    State(st): State<ChatState>,
    headers: HeaderMap,
    Path(community_id): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    todo!("0.6 rev1: send_message used a substrate API that is gone ([E0599] no associated function or constant named community found for struct ScopeRoom in the current scope: associated function or constant )")
}

// ─── GET /v1/chat/{community_id}/messages ───────────────────────────────────

/// Collect the community's transcript: every chat row authored by an ACTIVE
/// member, plus the structural composers that revise them.
///
/// Anchored on the ROSTER, not on the caller — a member reads the same
/// transcript regardless of who is asking, which is what makes the membership
/// gate the only thing standing between a non-member and the content.
async fn collect_messages(
    st: &ChatState,
    community_id: &str,
    owner: &Owner,
    // `Some(id)`: fetch the body of that row only. A send reads back the one
    // row it just wrote, and paying one blob fetch per row of room history to
    // find it made every send linear in the transcript.
    resolve_only: Option<&str>,
) -> Result<Vec<ChatMessage>, String> {
    todo!("0.6 rev1: collect_messages used a substrate API that is gone ([E0609] no field key_id on type Arc<edge::identity::LocalSigner>: unknown field)")
}

/// Once-per-process gate for the "body opened" timeline mark: `true` the first
/// time `attestation_id` is seen open here. Bounded — a chat corpus is small,
/// and the set is cleared rather than grown without limit, at the cost of one
/// repeated line per row after a clear.
fn first_open(attestation_id: &str) -> bool {
    static OPENED: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<String>>> =
        std::sync::OnceLock::new();
    let set = OPENED.get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()));
    let Ok(mut guard) = set.lock() else {
        return false;
    };
    if guard.len() > 8192 {
        guard.clear();
    }
    guard.insert(attestation_id.to_owned())
}

/// The other person in a pair room. Split out of [`room_context`] because a
/// `chat_read` delegate needs it and must not be made to acquire the owner's
/// capsule to get it.
async fn other_member(
    st: &ChatState,
    owner: &Owner,
    community_id: &str,
) -> Result<String, Response> {
    todo!("0.6 rev1: other_member used a substrate API that is gone ([E0277] the trait bound (): std::str::pattern::Pattern is not satisfied: the trait FnMut(char) is not implemented for ())")
}

/// The owner's signer plus the other member — the preamble a route needs when it
/// must ADVANCE the handshake or AUTHOR a row.
async fn room_context(
    st: &ChatState,
    headers: &HeaderMap,
    owner: &Owner,
    community_id: &str,
) -> Result<Option<(crate::owner_signer_capsule::OwnerSignerCapsule, String)>, Response> {
    let peer = other_member(st, owner, community_id).await?;
    let bearer = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::trim);
    let capsule = match crate::owner_signer_capsule::acquire(
        &st.engine,
        bearer,
        &owner.key_id,
        st.user_seed_dir.clone(),
    )
    .await
    {
        Ok(c) => c,
        Err(e) => {
            return Err(refuse(
                StatusCode::FORBIDDEN,
                "chat.author_signer_unavailable",
                format!(
                    "a chat room is keyed to the people in it, and this node cannot wield \
                     that identity right now: {e:?}"
                ),
            ))
        }
    };
    Ok(Some((capsule, peer)))
}

async fn load_message(
    st: &ChatState,
    community_id: &str,
    attestation_id: &str,
    owner: &Owner,
    // edge v25.0.0: the room key is gone (CIRISEdge#612); the membership gate
    // that used to ride on deriving it is `room_key`'s handshake, run by the caller.
) -> Result<Option<ChatMessage>, String> {
    Ok(
        collect_messages(st, community_id, owner, Some(attestation_id))
            .await?
            .into_iter()
            .find(|m| m.attestation_id == attestation_id),
    )
}

/// `GET /v1/chat/{community_id}/messages` → `{ "community_id", "messages": […],
/// "total" }`, oldest first.
async fn list_messages(
    State(st): State<ChatState>,
    headers: HeaderMap,
    Path(community_id): Path<String>,
) -> Response {
    todo!("0.6 rev1: list_messages used a substrate API that is gone ([E0277] the trait bound (): std::str::pattern::Pattern is not satisfied: the trait FnMut(char) is not implemented for ())")
}

/// `GET /v1/chat/{id}/messages` for an N-member room (CIRISServer#594).
///
/// No pair handshake gates the read: the body is sealed to the fold under the
/// room's DEK, and persist's admission (`require_member`, already run) is the
/// membership gate. The room's MLS group is advanced on the way through — with
/// the owner's signer when this session can wield it, and without (a
/// `chat_read` delegate) otherwise — and its state is reported beside the
/// transcript as `handshake`, never as a refusal.
async fn list_room_messages(
    st: &ChatState,
    headers: &HeaderMap,
    owner: &Owner,
    community_id: &str,
) -> Response {
    let capsule = if owner.caller.actor.is_none() {
        crate::owner_signer_capsule::acquire(
            &st.engine,
            bearer_of(headers),
            &owner.key_id,
            st.user_seed_dir.clone(),
        )
        .await
        .ok()
    } else {
        None
    };
    let handshake = match room_key_room(
        st,
        community_id,
        &owner.key_id,
        capsule.as_ref().map(|c| &**c.edge_signer()),
    )
    .await
    {
        Ok(state) => state,
        Err(e) => {
            tracing::warn!(
                room = %community_id,
                error = %e,
                "chat: the N-member room's MLS handshake did not advance on read"
            );
            RoomHandshake::NoAuthorSigner
        }
    };
    let (handshake_id, _) = handshake.note();
    match collect_messages(st, community_id, owner, None).await {
        Ok(messages) => {
            let messages = heads_only(messages);
            let total = messages.len();
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "community_id": community_id,
                    "cohort_scope": cohort_scope::COMMUNITY,
                    "kind": "room",
                    "messages": messages,
                    "total": total,
                    // An N-member room's content does not wait on the group:
                    // every message sealed to the fold opens for every member
                    // the fold named at seal time.
                    "ready": true,
                    "converges_on_its_own": handshake.converges_on_its_own(),
                    // THE SEND SIDE'S GATE: this node takes `attachment_attestation_id`
                    // on a send. An older one ignores the field and drops the file, so a
                    // client offers "Attach" only where this is `true`.
                    "accepts_attachments": true,
                    "handshake": handshake_id,
                    "viewer_duties": viewer_duties(
                        &*st.engine.federation_directory(),
                        &owner.key_id,
                        community_id,
                    )
                    .await,
                })),
            )
                .into_response()
        }
        Err(e) => refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "chat.store_unavailable",
            format!("read transcript: {e}"),
        ),
    }
}

/// Every row the room's members have written, deduplicated, in id order: what
/// a transcript, an edit chain and a revision all read from.
async fn rows_by<'a>(
    directory: &dyn crate::gone::persist::federation::FederationDirectory,
    members: impl Iterator<Item = &'a str>,
) -> Result<Vec<Attestation>, String> {
    let mut rows: Vec<Attestation> = Vec::new();
    for member in members {
        let mut by = directory
            .attestations_by_all(member)
            .await
            .map_err(|e| format!("list_attestations_by({member}): {e}"))?;
        rows.append(&mut by);
    }
    rows.sort_by(|a, b| a.attestation_id.cmp(&b.attestation_id));
    rows.dedup_by(|a, b| a.attestation_id == b.attestation_id);
    Ok(rows)
}

/// The transcript shows the HEAD of each edit chain: a message its author has
/// edited reads as the edit (which names it in `edits`). The earlier versions
/// stay on `GET …/messages/{id}/history`. Withdrawn and recanted rows stay,
/// with their status, because the room saw them.
fn heads_only(messages: Vec<ChatMessage>) -> Vec<ChatMessage> {
    messages
        .into_iter()
        .filter(|m| m.status != "superseded")
        .collect()
}

/// The author's own revisions of `target` among `rows` (edge's
/// `composer_is_authors`): nobody else's act changes a message.
fn authors_revisions<'a>(rows: &'a [Attestation], target: &Attestation) -> Vec<&'a Attestation> {
    todo!("0.6 rev1: authors_revisions used a substrate API that is gone ([E0061] this function takes 0 arguments but 2 arguments were supplied)")
}

/// The author's edit of `target`, if any. Two edits naming one row are one to
/// persist's replay dedup, so there is at most one that stands; the latest is
/// taken if a node somehow holds two.
fn next_edit<'a>(rows: &'a [Attestation], target: &Attestation) -> Option<&'a Attestation> {
    authors_revisions(rows, target)
        .into_iter()
        .filter(|r| r.attestation_type == attestation_type::SUPERSEDES)
        .max_by(|a, b| {
            a.asserted_at
                .cmp(&b.asserted_at)
                .then_with(|| a.attestation_id.cmp(&b.attestation_id))
        })
}

/// The author's retraction of `head`, if any; a recant outranks a withdraw.
fn retraction_of<'a>(rows: &'a [Attestation], head: &Attestation) -> Option<&'a Attestation> {
    let r = authors_revisions(rows, head);
    r.iter()
        .find(|c| c.attestation_type == attestation_type::RECANTS)
        .or_else(|| {
            r.iter()
                .find(|c| c.attestation_type == attestation_type::WITHDRAWS)
        })
        .copied()
}

/// The current head of the edit chain `id` belongs to, walking forward. Every
/// revision must name the head: persist's hide is one hop, and a second
/// composer naming an older version collides with the first in replay dedup.
/// So the client may send any id it holds and the node names the head.
fn resolve_head<'a>(rows: &'a [Attestation], id: &str) -> Option<&'a Attestation> {
    let mut cur = rows.iter().find(|r| r.attestation_id == id)?;
    for _ in 0..rows.len() {
        match next_edit(rows, cur) {
            Some(n) => cur = n,
            None => break,
        }
    }
    Some(cur)
}

/// The first version of the chain `id` belongs to, walking back through the
/// author's edits to the placed message.
fn chain_root<'a>(rows: &'a [Attestation], id: &str) -> Option<&'a Attestation> {
    todo!("0.6 rev1: chain_root used a substrate API that is gone ([E0061] this function takes 0 arguments but 2 arguments were supplied)")
}

/// `POST /v1/chat/{id}/messages/{attestation_id}/{supersede|withdraw|recant}`.
#[derive(Debug, Default, Deserialize)]
struct ReviseRequest {
    /// `supersede`: the new text.
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    content_type: Option<String>,
    /// `withdraw` / `recant`: a [`ciris_edge::chat::ComposerReason`] code.
    /// Absent is `unspecified`.
    #[serde(default)]
    reason: Option<String>,
}

/// **The author revises their own message** (CIRISEdge#917, CIRISPersist#1155).
///
/// The composer is BORN in the room at federation tier and put directly: it is
/// never a `self` row shared into the room, because a widening carries neither
/// the composer's type nor its target. It names the CURRENT HEAD of the
/// message's edit chain, resolved here from whatever id the client holds.
async fn revise_message(
    State(st): State<ChatState>,
    headers: HeaderMap,
    Path((community_id, attestation_id, action)): Path<(String, String, String)>,
    body: axum::body::Bytes,
) -> Response {
    todo!("0.6 rev1: revise_message used a substrate API that is gone ([E0599] no associated function or constant named from_row found for struct chat::ChatMessage in the current scope: associated function or co)")
}

/// `GET /v1/chat/{id}/messages/{attestation_id}/history` → `{chain: [...]}`,
/// oldest first: the posted message, each of its author's edits, and the
/// retraction that ended it, if any. Any id in the chain finds the whole chain.
async fn message_history(
    State(st): State<ChatState>,
    headers: HeaderMap,
    Path((community_id, attestation_id, action)): Path<(String, String, String)>,
) -> Response {
    todo!("0.6 rev1: message_history used a substrate API that is gone ([E0599] no associated function or constant named from_row found for struct chat::ChatMessage in the current scope: associated function or co)")
}

// ─── Router ─────────────────────────────────────────────────────────────────

/// The contacts + chat router. Takes no key id: the node's own federation
/// key_id and the responsible party's are BOTH resolved from the engine at
/// request time (CIRISServer#372 Level 2 — with no parameter there is no second
/// value to mismatch).
///
/// `node_signer` is the one thing that cannot be resolved from the engine: edge
/// signs with its OWN `LocalSigner` type, and the Engine holds persist's. It is
/// the same sealed federation key either way — built once at boot, from the same
/// classical and ML-DSA-65 halves the edge transport signer wraps.
pub fn router(
    engine: Arc<Engine>,
    node_signer: Arc<crate::gone::edge::identity::LocalSigner>,
    user_seed_dir: std::path::PathBuf,
    routes: Option<Arc<crate::gone::edge::transport::reticulum::ReticulumTransport>>,
    scope_lifecycle: Option<Arc<crate::gone::edge::scope_lifecycle::ScopeLifecycle>>,
) -> Router {
    router_with_driver(engine, node_signer, user_seed_dir, routes, scope_lifecycle).0
}

/// [`router`], plus the [`PairRoomDriver`] over the SAME room state — the
/// MLS groups the routes hold are the ones the driver advances, so a read
/// and a tick never key one room twice.
pub fn router_with_driver(
    engine: Arc<Engine>,
    node_signer: Arc<crate::gone::edge::identity::LocalSigner>,
    user_seed_dir: std::path::PathBuf,
    routes: Option<Arc<crate::gone::edge::transport::reticulum::ReticulumTransport>>,
    scope_lifecycle: Option<Arc<crate::gone::edge::scope_lifecycle::ScopeLifecycle>>,
) -> (Router, PairRoomDriver) {
    let state = ChatState {
        engine,
        user_seed_dir,
        rooms: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
        node_signer,
        routes,
        scope_lifecycle,
    };
    let router = Router::new()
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
        // CIRISServer#657 — withdraw one consent:replication grant by id. Here,
        // not in `federation_admin`, because a withdrawal is signed with the
        // OWNER's pen and this router holds the owner-seed location the capsule
        // needs; `federation_admin` authors nothing as the owner.
        .route(
            "/v1/federation/peering/revoke",
            axum::routing::post(revoke_grant),
        )
        .route("/v1/chat", axum::routing::post(start_chat))
        .route(
            "/v1/chat/{community_id}/messages",
            axum::routing::get(list_messages).post(send_message),
        )
        // The author's revisions of a message, and the chain they make
        // (CIRISEdge#917, CIRISPersist#1155). One route: `{action}` is
        // `supersede` / `withdraw` / `recant` on POST and `history` on GET.
        .route(
            "/v1/chat/{community_id}/messages/{attestation_id}/{action}",
            axum::routing::get(message_history).post(revise_message),
        )
        // CIRISServer#594 — N-member rooms and affiliations: the same state,
        // the same owner gate, the same signer.
        .merge(crate::communities::routes())
        .with_state(state.clone());
    (router, PairRoomDriver(state))
}









#[cfg(test)]
mod tests {
    use super::*;

    /// The derived id is order-free — the two ends dial the same room without
    /// agreeing on who initiated.
    #[test]
    fn pair_id_is_order_free() {
        assert_eq!(
            pair_community_key_id("alice", "bob"),
            pair_community_key_id("bob", "alice")
        );
    }

    /// The separator is load bearing: without it `("ab","c")` and `("a","bc")`
    /// hash the same bytes and two unrelated pairs share one room.
    #[test]
    fn pair_id_does_not_collide_across_split_points() {
        assert_ne!(
            pair_community_key_id("ab", "c"),
            pair_community_key_id("a", "bc")
        );
    }

    #[test]
    fn pair_id_carries_its_prefix() {
        let id = pair_community_key_id("a", "b");
        assert!(id.starts_with(PAIR_COMMUNITY_PREFIX), "{id}");
        assert_eq!(id.len(), PAIR_COMMUNITY_PREFIX.len() + 64);
    }

    // The room's NAME is edge's now — `chat::pair_community` formats it from
    // the same sorted pair, and it rides inside `Community::signing_envelope`,
    // so the property this used to assert is pinned where the string is built
    // rather than beside a copy of it.

    // ─── CIRISServer#602 — re-proposals are carried, reasons are tokens ─────

    fn edge_signer(key_id: &str, seed: u8) -> crate::gone::edge::identity::LocalSigner {
        crate::gone::edge::identity::LocalSigner::new(
            key_id,
            Arc::new(
                ciris_keyring::Ed25519SoftwareSigner::from_bytes(&[seed; 32], key_id)
                    .expect("ed25519 seed"),
            ),
            Some(Arc::new(
                ciris_keyring::MlDsa65SoftwareSigner::from_seed_bytes(
                    &[seed ^ 0x55; 32],
                    format!("{key_id}-pqc"),
                )
                .expect("ml-dsa seed"),
            )),
        )
    }

    fn mls_store(tag: &str) -> crate::gone::edge::mls::ScopeStateProvider {
        crate::gone::edge::mls::ScopeStateProvider::new(Arc::new(
            crate::gone::persist::encrypted_kv::XChaChaKvStore::open_in_memory(tag.as_bytes())
                .expect("in-memory MLS store"),
        ))
    }

    /// Two members, A (creator) and B, both commit against one epoch and A's
    /// claim is earlier. B hears A: edge rolls B back, applies A's commit and
    /// re-proposes B's rotate. Returns both groups, B's lost original, and
    /// B's re-proposals — the `reproposed` edge marks `must_use`.
    async fn lost_contest(
        room: &str,
    ) -> (
        crate::gone::edge::mls::CohortGroup,
        crate::gone::edge::mls::CohortGroup,
        crate::gone::edge::mls::CohortCommit,
        Vec<crate::gone::edge::mls::CohortCommit>,
    ) {
        use crate::gone::edge::mls::cohort_group::mint_cohort_key_material;
        use crate::gone::edge::mls::{ClaimedApplyOutcome, CohortGroup};
        let t0 = chrono::Utc::now();
        let a = CohortGroup::create(mls_store("a"), room, "node-a", 16)
            .await
            .expect("create");
        let (mb, kpb) = mint_cohort_key_material("node-b").expect("mint B");
        let add_b = a.add_member("node-b", kpb).await.expect("add B");
        let b = CohortGroup::join(
            mls_store("b"),
            room,
            mb,
            add_b.welcome().expect("an Add carries a Welcome"),
            16,
        )
        .await
        .expect("join");
        let ca = a
            .rotate_at(t0 + chrono::Duration::seconds(10))
            .await
            .expect("A rotates");
        let cb = b
            .rotate_at(t0 + chrono::Duration::seconds(20))
            .await
            .expect("B rotates");
        let outcome = b
            .apply_remote_commit_claimed(ca.commit(), Some(ca.claim().clone()))
            .await
            .expect("B applies A's earlier commit");
        let ClaimedApplyOutcome::Superseded { reproposed, .. } = outcome else {
            panic!("the earlier claim must win and B must roll back: {outcome:?}");
        };
        (a, b, cb, reproposed)
    }

    /// THE PROPERTY #602 needed: a lost contest's re-proposal leaves this node
    /// as a row authored by the committer, bound to the claim the peer
    /// contests — and a peer that applies it converges with this node.
    #[tokio::test]
    async fn a_reproposal_is_carried_as_a_commit_row_the_winner_can_apply() {
        use crate::gone::edge::mls::{ClaimedApplyOutcome, CommitClaim};
        let room = "room-602-carried";
        let (a, b, cb_lost, reproposed) = lost_contest(room).await;
        assert_eq!(reproposed.len(), 1, "B's rotate is re-proposed, not lost");
        let expected_epoch = reproposed[0].epoch();
        let commit_bytes = reproposed[0].commit().to_vec();

        let author = edge_signer("node-b", 0xB0);
        let mut sink: Vec<Attestation> = Vec::new();
        let carried = carry_reproposals(room, Some(&author), reproposed, |row| {
            let id = row.attestation_id.clone();
            sink.push(row);
            std::future::ready(Ok::<_, String>(id))
        })
        .await;
        assert_eq!(carried.placed.len(), 1, "{carried:?}");
        assert!(carried.failed.is_empty(), "{carried:?}");
        assert_eq!(carried.no_author, 0);
        assert_eq!(sink.len(), 1, "the row reached the placement door");
        let row = &sink[0];
        assert_eq!(carried.placed[0], row.attestation_id);
        assert_eq!(
            row.attesting_key_id, "node-b",
            "the row's author IS the claim's committer (edge refuses otherwise)"
        );

        // A hears B's lost original (discarded), then B's re-proposal AS CARRIED
        // BY THE ROW: the claim is rebuilt from the row exactly as edge's
        // `commits_from` rebuilds it on a receiver.
        let lost = a
            .apply_remote_commit_claimed(cb_lost.commit(), Some(cb_lost.claim().clone()))
            .await
            .expect("A contests B's original");
        assert!(
            matches!(lost, ClaimedApplyOutcome::Discarded { .. }),
            "B's original loses on A: {lost:?}"
        );
        let from_row = CommitClaim::new(row.asserted_at, row.attesting_key_id.clone());
        let applied = a
            .apply_remote_commit_claimed(&commit_bytes, Some(from_row))
            .await
            .expect("A applies the carried re-proposal");
        assert!(
            matches!(applied, ClaimedApplyOutcome::Applied(_)),
            "the re-proposal applies on the winner: {applied:?}"
        );
        assert_eq!(a.epoch().await, expected_epoch);
        assert_eq!(b.epoch().await, expected_epoch);
        assert_eq!(
            a.destination_secret().await.expect("A secret").as_bytes(),
            b.destination_secret().await.expect("B secret").as_bytes(),
            "both members converge on one line once the re-proposal is carried"
        );
    }

    /// Without an author the re-proposal cannot be carried (the row's author
    /// MUST be the committer) — and that is counted, not silently dropped.
    #[tokio::test]
    async fn a_reproposal_without_an_author_is_counted_not_dropped() {
        let (_, _, _, reproposed) = lost_contest("room-602-no-author").await;
        let n = reproposed.len();
        assert!(n > 0);
        let mut calls = 0usize;
        let carried = carry_reproposals("room-602-no-author", None, reproposed, |_row| {
            calls += 1;
            std::future::ready(Ok::<_, String>(String::new()))
        })
        .await;
        assert_eq!(carried.no_author, n);
        assert!(carried.placed.is_empty());
        assert_eq!(calls, 0, "nothing reaches the placement door unsigned");
    }

    /// A placement refusal names the epoch and the error — a caller that only
    /// saw "carried" could not know B's line never left this node.
    #[tokio::test]
    async fn a_placement_failure_is_named() {
        let room = "room-602-refused";
        let (_, _, _, reproposed) = lost_contest(room).await;
        let epoch = reproposed[0].epoch();
        let author = edge_signer("node-b", 0xB0);
        let carried = carry_reproposals(room, Some(&author), reproposed, |_row| {
            std::future::ready(Err::<String, _>("put refused".to_owned()))
        })
        .await;
        assert!(carried.placed.is_empty());
        assert_eq!(carried.failed, vec![format!("epoch {epoch}: put refused")]);
    }

    /// Nothing to carry is not an event.
    #[tokio::test]
    async fn no_reproposals_places_nothing() {
        let author = edge_signer("node-b", 0xB0);
        let carried = carry_reproposals("r", Some(&author), Vec::new(), |_row| {
            std::future::ready(Ok::<_, String>(String::new()))
        })
        .await;
        assert!(carried.placed.is_empty() && carried.failed.is_empty());
        assert_eq!((carried.no_author, carried.welcome_not_carried), (0, 0));
    }

    /// The transcript's `unopened_reason` is edge's `kind()` token for EVERY
    /// arm — never the `Display` sentence — and every token is documented in
    /// [`UNOPENED_REASONS`]. The drive-shared four are the drive's words.
    #[test]
    fn every_unopened_arm_is_a_documented_token_not_a_sentence() {
        use crate::gone::edge::chat::UnopenedReason as R;
        let d = || "the substrate's sentence: with a colon".to_owned();
        let arms = [
            R::NotFetched { detail: d() },
            R::NotGranted { detail: d() },
            R::AwaitingKey { detail: d() },
            R::Evicted { detail: d() },
            R::Withdrawn { detail: d() },
            R::SealMismatch { detail: d() },
            R::MalformedRow { detail: d() },
            R::NotText { detail: d() },
            R::Substrate { detail: d() },
        ];
        let mut seen = std::collections::BTreeSet::new();
        for arm in &arms {
            let (token, detail) = unopened_token(arm);
            assert_eq!(token, arm.kind());
            assert!(
                UNOPENED_REASONS.contains(&token),
                "`{token}` reaches clients but is not in UNOPENED_REASONS"
            );
            assert!(
                !token.contains(':') && !token.contains(' '),
                "a token, not a sentence: {token}"
            );
            assert_eq!(detail, d(), "the detail is the substrate's own sentence");
            seen.insert(token);
        }
        // Edge's arms, plus the two words that are the server's own: a body
        // that opened and the room's moderator withheld (`room_moderation`),
        // and one a moderator took down (`room_takedown`, 0.5.247).
        for own in [UNOPENED_WITHHELD, UNOPENED_TAKEN_DOWN] {
            assert!(
                !seen.contains(own),
                "`{own}` is the server's, not an edge arm's"
            );
            seen.insert(own);
        }
        assert_eq!(
            seen.len(),
            UNOPENED_REASONS.len(),
            "every documented token is reachable, and no two arms share one"
        );
        assert!(UNOPENED_REASONS.contains(&UNOPENED_POINTER));
        for shared in ["not_fetched", "not_granted", "evicted", "seal_mismatch"] {
            assert!(
                crate::drive::BYTE_STATES.contains(&shared),
                "`{shared}` means the same fact on the drive and must be the same word"
            );
        }
    }
}

// ─── The pair-room driver (edge v38 / persist v52) ──────────────────────────

/// **A pair room converges with nobody reading it.**
///
/// A person asks for a chat ONCE (`POST /v1/chat`) and waits. Since edge v38
/// the room needs four acts across two nodes before a message can be sealed:
/// the joiner ACCEPTS the creator's invitation (only one matching an intent
/// the person recorded — [`crate::pair_intents`]), the creator WIDENS the
/// roster on that acceptance, the joiner publishes its MLS KeyPackage, and the
/// creator answers with the Welcome. Every one of them ran only inside a
/// request (a read or a send of the room). The Docker chat ladder showed the
/// consequence: node-b called `POST /v1/chat` once and never read the room
/// again, so its KeyPackage was never published, node-a's room stayed
/// `AwaitingPeer`, and node-a's send was refused 503 (the native harness hid
/// it by polling both sides). This driver runs the same calls on its own
/// `loop_cadence` slot (`pair_rooms`) — [`pair_intents::advance`], edge's
/// `widen_on_acceptance` via [`crate::membership_invites::widen_held_acceptances`],
/// and [`room_key`] with the person's pen — for every pair room this node's
/// person asked for or is seated in. Authority: the owner BINDING
/// (`owner_signer_capsule::for_owned_node_in`), as for every loop that signs
/// for the person; an unclaimed node drives nothing.
///
/// [`pair_intents::advance`]: crate::pair_intents::advance
#[derive(Clone)]
pub struct PairRoomDriver(ChatState);

/// The driver's period: the node's common 30 s (`loop_cadence`'s premise).
pub const PAIR_ROOM_DRIVE_EVERY: std::time::Duration = std::time::Duration::from_secs(30);
const PAIR_ROOM_HURRY_EVERY: std::time::Duration = std::time::Duration::from_secs(3);
const PAIR_ROOM_HURRY_FOR: std::time::Duration = std::time::Duration::from_secs(90);

impl PairRoomDriver {
    /// One pass. Returns `(room, state)` for every seated pair room it keyed or
    /// tried to (`state` is [`RoomHandshake`]'s word).
    pub async fn drive_once(&self) -> Vec<(String, String)> {
        drive_pair_rooms(&self.0).await
    }

    /// The loop, until `shutdown` flips.
    pub fn spawn(
        self,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<()> {
        crate::workload::spawn_loop("pair_rooms", async move {
            let mut schedule =
                crate::loop_cadence::Cadence::new("pair_rooms", PAIR_ROOM_DRIVE_EVERY);
            loop {
                if *shutdown.borrow() {
                    break;
                }
                tokio::select! {
                    () = schedule.tick() => {}
                    () = pair_room_wake().notified() => {}
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() { break; }
                        continue;
                    }
                }
                let _ = self.drive_once().await;
                // The room-seat worker's retry rides this tick (CC C559).
                crate::room_seat::sweep();
            }
            tracing::info!("pair-room driver stopped");
        })
    }
}

/// Runs the next pair-room pass now.
fn pair_room_wake() -> &'static tokio::sync::Notify {
    static WAKE: std::sync::OnceLock<tokio::sync::Notify> = std::sync::OnceLock::new();
    WAKE.get_or_init(tokio::sync::Notify::new)
}

/// A person just asked for a chat and is waiting. The join takes four acts across
/// two nodes (acceptance, widening, KeyPackage, Welcome), and at the driver's 30 s
/// each one waited out a pass: 37 of the 39 s from accept to first message on the
/// native mesh. So pass every [`PAIR_ROOM_HURRY_EVERY`] for [`PAIR_ROOM_HURRY_FOR`].
pub(crate) fn hurry_pair_rooms() {
    static UNTIL: std::sync::Mutex<Option<tokio::time::Instant>> = std::sync::Mutex::new(None);
    let now = tokio::time::Instant::now();
    let Ok(mut until) = UNTIL.lock() else { return };
    let running = until.is_some_and(|u| u > now);
    *until = Some(now + PAIR_ROOM_HURRY_FOR);
    drop(until);
    if running {
        return;
    }
    pair_room_wake().notify_one();
    tokio::spawn(async {
        loop {
            tokio::time::sleep(PAIR_ROOM_HURRY_EVERY).await;
            let more = UNTIL
                .lock()
                .is_ok_and(|u| u.is_some_and(|u| u > tokio::time::Instant::now()));
            if !more {
                return;
            }
            pair_room_wake().notify_one();
        }
    });
}

/// Say a pair-room driver fact once per change (it runs every 30 s).
fn driver_says(key: &str, line: String, warn: bool) {
    static LAST: std::sync::OnceLock<std::sync::Mutex<HashMap<String, String>>> =
        std::sync::OnceLock::new();
    let last = LAST.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
    let Ok(mut last) = last.lock() else { return };
    if last.get(key) == Some(&line) {
        return;
    }
    last.insert(key.to_owned(), line.clone());
    if warn {
        tracing::warn!(detail = %line, "pair-room driver: idle — {key}");
    } else {
        tracing::info!(detail = %line, "pair-room driver: {key}");
    }
}

/// Whether an N-member room has work for the driver: no group held here yet, or a
/// roster that differs from the group's members (someone to add, someone to
/// remove). One roster read; a quiet room does no MLS work and no further read.
async fn room_has_pending_member(st: &ChatState, room: &str) -> bool {
    todo!("0.6 rev1: room_has_pending_member used a substrate API that is gone ([E0599] no method named member_key_ids found for struct Arc<mls::CohortGroup> in the current scope: method not found in Arc<mls::CohortGroup)")
}

async fn drive_pair_rooms(st: &ChatState) -> Vec<(String, String)> {
    // 0.6: `MembershipWidener` is gone; the pair-room driver returns with the
    // room port. It drives no room.
    let _ = st;
    static SAID: std::sync::Once = std::sync::Once::new();
    SAID.call_once(|| tracing::info!("0.6: pair-room driver not ported"));
    Vec::new()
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

#[cfg(test)]
mod refusal_copy_tests {
    use super::*;
    use crate::gone::edge::contact::{LadderStall as S, Rung};

    /// #776 — every contact-ladder refusal a person reads is plain language: no
    /// rung, announce, admit, peering, bookmark, directory, key body, ladder.
    #[tokio::test]
    async fn contact_refusals_speak_plainly_to_people() {
        let banned = [
            "rung",
            "announce",
            "admit",
            "peering",
            "bookmark",
            "directory",
            "key body",
            "ladder",
            "consent grant",
        ];
        let stalls = vec![
            S::NotYetDiscovered {
                fed_id: "francesco-x".into(),
            },
            S::Unreachable {
                fed_id: "francesco-x".into(),
            },
            S::AwaitingConsent {
                fed_id: "francesco-x".into(),
            },
            S::ConsentNotGranted {
                fed_id: "francesco-x".into(),
            },
            S::PriorRungIncomplete {
                rung: Rung::Discover,
                prior: Rung::Announce,
            },
            S::MalformedCode {
                detail: "base32 decode failed".into(),
            },
            S::CodeIdentityMismatch {
                claimed_key_id: "a".into(),
                derived_key_id: "b".into(),
            },
            S::DirectoryUnreadable { key_id: "k".into() },
        ];
        for stall in stalls {
            let resp = contact_stall_refusal(&stall);
            let bytes = axum::body::to_bytes(resp.into_body(), 1 << 16)
                .await
                .unwrap();
            let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            let msg = body["error"].as_str().unwrap().to_lowercase();
            assert!(
                body["reason_id"].as_str().unwrap().starts_with("contacts."),
                "reason_id kept: {body}"
            );
            for w in banned {
                assert!(
                    !msg.contains(w),
                    "{stall:?}: the person-facing text says {w:?}: {msg}"
                );
            }
        }
    }
}
