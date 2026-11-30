//! **Communities and affiliations — N-member rooms** (CIRISServer#594,
//! `FSD/ROSTER_AND_DRIVE_CRUD.md` §4).
//!
//! The pair room (`POST /v1/chat`) is a two-person `Community` whose id is
//! derived from the pair. This module is everything wider: a room founded by
//! the caller with any number of members, grown and shrunk on persist v48's
//! two roster planes, governed by the room's own declared
//! `consensus_protocol`, and read back through the one roster fold.
//!
//! | route | what it moves | the substrate door |
//! |---|---|---|
//! | `POST /v1/communities` | a `Community` record, owner-signed | `put_community` (`chat::signed_community`) |
//! | `GET /v1/communities` | the rooms the caller is ACTIVE in (pair rooms included) | fold over `list_communities_for_member` ∪ the widening plane |
//! | `GET /v1/communities/{id}` | record + effective roster + roles + appointed moderators | `effective_roster`, `appointed_moderators_of` |
//! | `POST /v1/communities/{id}/members` | a `CommunityMembershipWidening` | `put_community_membership_widening` |
//! | `DELETE /v1/communities/{id}/members/{key_id}` | a `CommunityMembershipRevocation` (rotates the DEK) | `put_community_membership_revocation` |
//! | `POST /v1/communities/{id}/members/{key_id}/role` | a widening carrying the new role | `put_community_membership_widening` |
//! | `POST /v1/communities/{id}/leave` | the caller's own revocation | `put_community_membership_revocation` |
//! | `DELETE /v1/communities/{id}` | a revocation of every active member | `put_community_membership_revocation` × N |
//! | `POST /v1/communities/{id}/changes/{envelope,cosign,assemble}` | the two-phase quorum flow | `build_membership_change_envelope`, `verify_membership_quorum` |
//!
//! # The rules this module keeps (FSD §1)
//!
//! * **The human signs.** Every record and every roster row is signed with the
//!   owner's fed-ID pen (`owner_signer_capsule::acquire`), never the node key.
//!   The pair room's record stays node-signed (`contacts_chat::start_chat`):
//!   its bytes are derived identically by both ends, and changing its signer
//!   would change nothing a reader can check while risking a roster fork.
//! * **Delegates never author roster changes** — every write names
//!   `CapabilityVerb::ChatAuthor`, which is on the never-delegatable list:
//!   a roster row signed under the owner's key outlives any delegation that
//!   asked for it. Reads name `ChatRead`, as the transcript does.
//! * **The roster is the FOLD.** Membership is `effective_roster` (record ∪
//!   widenings − revocations, latest event wins, a removal wins a tie). This
//!   module never reads `community.members` for a decision;
//!   `tests/no_raw_roster_reads.rs` fails the build if anything in `src/` does.
//! * **Governance is the room's own declared rule** — see [`Protocol`] and
//!   [`tally`]. Leaving is always your own act and never subject to it.
//! * **A non-member cannot find out a room is there**: every read and write
//!   answers `community.not_found` (404) for a room the caller is not active
//!   in, exactly as for a room that does not exist.
//!
//! # What persist does NOT enforce for us (CIRISPersist#908)
//!
//! The replicated widening and revocation doors verify the SIGNATURE, not the
//! signer's standing in the room. So the protocol is enforced HERE, before any
//! row this server authors is written; a row a peer authors is admitted by
//! persist alone until #908 lands.
//!
//! # What a widened member cannot do yet (CIRISPersist#907)
//!
//! persist's caller admission (`build_caller_admission` →
//! `list_communities_for_member_active`) walks the RECORD's members and
//! ignores the widening plane, so a member added through
//! `POST /v1/communities/{id}/members` is listed, shown and sealed to by the
//! fold — and still refused by the message read gate (`chat.not_a_member`).
//! The route is built anyway; `tests/community_crud.rs` pins the gap as an
//! ignored red test named for #907.
//!
//! **Corrected 0.5.218 (persist v49.0.0).** Both sections above describe the
//! pins before v49. #908 landed: every replicated widening and revocation is
//! judged at persist's door by the room's own `consensus_protocol` over the
//! row's co-signatures (`crate::roster_rows` gathers them), so a peer-authored
//! row no longer rides on the signature alone. #907 landed: the caller
//! admission folds the widening plane, so a widened member reads the room's
//! messages — `a_widened_member_reads_the_rooms_messages_cirispersist_907`
//! runs, un-ignored.
//!
//! # Consent to join (0.5.218)
//!
//! Nobody joins a room without their own acceptance (the maintainer's ruling
//! of 2026-09-30; CIRISConstitution#133, `FSD/MEMBERSHIP_INVITES.md`). A
//! contact grant is THIS node's consent toward them, not theirs to join. Until
//! persist can carry a proposal and record the acceptance (CIRISPersist#955,
//! v52), `POST /v1/communities/{id}/members`, the quorum flow's envelope /
//! cosign / assemble on an `add`, and a create naming anyone but the founder
//! answer 409 `membership.consent_required` (`refuse_if_joining`,
//! `crate::family_api::membership_consent_required` (removed at persist v52)). Pair rooms keep their
//! own consent — the contact grant each side authors — and are untouched.
//!
//! **At persist v52.0.0 / edge v38.0.0 the door opens as the invite flow**
//! (`crate::membership_invites`, `FSD/MEMBERSHIP_INVITES.md` §3): `POST
//! …/invites` (and `POST …/members`, its alias, answering 202 `{state:
//! "invited", proposal_id}`) writes a `membership:proposal:v1` signed by one
//! inviter — a founder under `founder_only`, any member otherwise; the invitee
//! accepts with their own pen on their own node; persist admits the WIDENING
//! that seats them only on that acceptance (`check_growth_accepted`). Under
//! `founder_only` the founder's single-signature widening is written by edge's
//! bridge on the acceptance's arrival (`membership_widener`) or when a member
//! lists the invites; under any other protocol the group seats them with the
//! existing `add` (direct or envelope → cosign → assemble), which persist now
//! refuses by name until the acceptance is held. `refuse_if_joining` and the
//! interim 409 are gone; a create naming others is refused
//! `membership.founding_member_unsigned` (persist Q1). The PAIR room no longer
//! keeps "its own consent" either: since edge v38 it is founded by its opener
//! alone and the other person joins by accepting (`contacts_chat::start_chat`).
//!
//! This file deliberately allows `clippy::result_large_err`: its helpers
//! return the finished refusal `Response` as their error, the same shape the
//! rest of the chat surface uses, so a refusal is decided exactly once.
#![allow(clippy::result_large_err)]

use std::collections::{BTreeMap, BTreeSet};

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use crate::gone::edge::chat::{CHAT_ATTESTATION_PREFIX, PAIR_COMMUNITY_PREFIX};
use crate::gone::persist::federation::admission::{self, MEMBER_ROLE_FOUNDER};
use crate::gone::persist::federation::cohort::Cohort;
use crate::gone::persist::federation::types::{
    cohort_scope, consensus_protocol, Community, CommunityMember, CommunityMembershipWidening,
    SignedCommunityMembershipWidening,
};
use crate::gone::persist::federation::FederationDirectory;
use crate::gone::verify::threshold::{ThresholdError, ThresholdMember, ThresholdSignature};

use crate::auth::gate::CapabilityVerb;
use crate::auth::refusal::{refuse, refuse_with};
use crate::contacts_chat::{
    active_roster, bearer_of, ensure_owner_content_occurrence, require_owner, require_verb,
    ChatState, Owner,
};
use crate::owner_signer_capsule::OwnerSignerCapsule;
use crate::roster_rows::{cosignatures_for, thresholds, ChangeSignature, RowSignature};

/// The `policy_blob` member that carries a room's audience tier — persist's
/// own documented home for the `cohort_scope` membership label
/// (`Community::policy_blob`, §8.1.13.3).
const TIER_POLICY_FIELD: &str = "cohort_scope";

/// The role word a client sends for an ordinary member. Stored as NO role on
/// the roster (persist's reading of `role: None`), so the two spellings of
/// "plain member" cannot diverge.
const MEMBER_ROLE_MEMBER: &str = "member";

/// Longest room name accepted. The name rides inside the signed record, and a
/// record is replicated to every member's node.
const MAX_NAME_CHARS: usize = 200;

/// Page ceiling for `GET /v1/communities` (FSD §1 rule 8: every list route
/// carries a resume cursor).
const MAX_LIST_LIMIT: usize = 500;
const DEFAULT_LIST_LIMIT: usize = 100;

// ─── Vocabulary ─────────────────────────────────────────────────────────────

/// A room's audience tier (FSD §4): `community`, or `affiliations` — the same
/// machinery at `Cohort::Affiliations`, whose version chain persist keeps
/// under its own discriminator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tier {
    Community,
    Affiliations,
}

impl Tier {
    fn parse(s: &str) -> Option<Self> {
        match s {
            cohort_scope::COMMUNITY => Some(Self::Community),
            cohort_scope::AFFILIATIONS => Some(Self::Affiliations),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Community => cohort_scope::COMMUNITY,
            Self::Affiliations => cohort_scope::AFFILIATIONS,
        }
    }

    fn cohort(self) -> Cohort {
        match self {
            Self::Community => Cohort::Community,
            Self::Affiliations => Cohort::Affiliations,
        }
    }
    /// The membership scope a proposal for this room is filed and read under.
    /// persist v54 (CIRISPersist#1034, CC 4.4.3.2.8) refuses a proposal
    /// addressed under a cohort other than the one the signed record declares,
    /// so an affiliation's invitations ride `affiliations`, never `community`
    /// (edge v41.0.1 `GroupScope::Affiliations`).
    fn group_scope(self) -> crate::gone::edge::membership::GroupScope {
    todo!("0.6 rev1: group_scope used a substrate API that is gone ([E0599] no associated function or constant named Community found for struct GroupScope in the current scope: associated function or constant)")
}

    /// Read off the record's policy blob. Absent or anything else is
    /// `community` — the tier every pair room and every pre-#594 room has.
    fn of(record: &Community) -> Self {
        match record
            .policy_blob
            .as_ref()
            .and_then(|b| b.get(TIER_POLICY_FIELD))
            .and_then(serde_json::Value::as_str)
        {
            Some(cohort_scope::AFFILIATIONS) => Self::Affiliations,
            _ => Self::Community,
        }
    }
}

/// The room's declared governance rule, parsed. Only the four forms this
/// server can EVALUATE are accepted at create; a room that arrives from a peer
/// declaring `weighted:*` / `custom:*` can be read but not changed here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Protocol {
    /// One active founder's signature (or, for a plain-member add/remove, an
    /// appointed moderator's).
    FounderOnly,
    /// Every active member (a removal does not wait on its own target).
    Unanimous,
    /// A strict majority of the active members.
    Majority,
    /// `quorum:M/N`, verified by persist's `verify_membership_quorum`.
    Quorum { m: usize, n: usize },
}

impl Protocol {
    fn parse(s: &str) -> Option<Self> {
        match s {
            consensus_protocol::FOUNDER_ONLY => Some(Self::FounderOnly),
            consensus_protocol::UNANIMOUS => Some(Self::Unanimous),
            consensus_protocol::MAJORITY => Some(Self::Majority),
            other => {
                let (m, n) = other
                    .strip_prefix(consensus_protocol::QUORUM_PREFIX)?
                    .split_once('/')?;
                let (m, n): (usize, usize) = (m.parse().ok()?, n.parse().ok()?);
                // Strict majority (`2M > N`), the only quorum verify admits:
                // a 1/2 room has two disjoint quorums.
                (m >= 1 && m <= n && m.checked_mul(2)? > n).then_some(Self::Quorum { m, n })
            }
        }
    }
}

fn strict_majority(n: usize) -> usize {
    n / 2 + 1
}

fn kind_of(community_id: &str) -> &'static str {
    todo!("0.6 rev1: kind_of used a substrate API that is gone ([E0277] the trait bound (): std::str::pattern::Pattern is not satisfied: the trait FnMut(char) is not implemented for ())")
}

/// Persist stores instants at millisecond resolution; a signature over finer
/// digits is a signature over bytes the row never carries.
fn to_ms(t: chrono::DateTime<chrono::Utc>) -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::from_timestamp_millis(t.timestamp_millis()).unwrap_or(t)
}

/// `member` and an absent role are the same fact on the roster.
fn normalize_role(role: Option<&str>) -> Option<String> {
    match role.map(str::trim) {
        None | Some("") | Some(MEMBER_ROLE_MEMBER) => None,
        Some(r) => Some(r.to_owned()),
    }
}

fn role_token(role: Option<&str>) -> &str {
    role.unwrap_or(MEMBER_ROLE_MEMBER)
}

// ─── Refusals — one function per id, so one id is one sentence ──────────────

fn store_unavailable(what: impl std::fmt::Display) -> Response {
    refuse(
        StatusCode::SERVICE_UNAVAILABLE,
        "community.store_unavailable",
        format!("the directory could not be read or written: {what}"),
    )
}

fn not_found(community_id: &str) -> Response {
    // The SAME answer for "does not exist" and "you are not in it": a
    // non-member must not learn a room is there (FSD §3 "hidden, not refused").
    refuse(
        StatusCode::NOT_FOUND,
        "community.not_found",
        format!("no community {community_id:?} that you are an active member of"),
    )
}

fn malformed(detail: impl std::fmt::Display) -> Response {
    refuse(
        StatusCode::BAD_REQUEST,
        "community.malformed_body",
        format!("the request body is not what this route takes: {detail}"),
    )
}

fn not_authorized(protocol: &str, detail: impl std::fmt::Display) -> Response {
    refuse(
        StatusCode::FORBIDDEN,
        "community.not_authorized",
        format!("this room's consensus protocol ({protocol}) is not satisfied: {detail}"),
    )
}

fn not_a_member(key_id: &str) -> Response {
    refuse(
        StatusCode::CONFLICT,
        "community.not_a_member",
        format!("{key_id:?} is not an active member of this room"),
    )
}

fn already_member(key_id: &str) -> Response {
    refuse(
        StatusCode::CONFLICT,
        "community.already_member",
        format!("{key_id:?} is already an active member of this room"),
    )
}

fn last_founder(key_id: &str) -> Response {
    refuse(
        StatusCode::CONFLICT,
        "community.last_founder",
        format!(
            "{key_id:?} is the room's last founder and the room has other members — \
             appoint another founder first (POST …/members/{{key_id}}/role), or dissolve the room"
        ),
    )
}

fn pair_room_fixed(community_id: &str) -> Response {
    refuse(
        StatusCode::CONFLICT,
        "community.pair_room_fixed",
        format!(
            "{community_id:?} is a two-person room whose id is derived from the pair — its \
             roster IS its identity and cannot change. Open a room (POST /v1/communities) to \
             talk with more people"
        ),
    )
}

fn write_failed(detail: impl std::fmt::Display) -> Response {
    refuse(
        StatusCode::INTERNAL_SERVER_ERROR,
        "community.write_failed",
        format!("the roster change could not be written: {detail}"),
    )
}

fn change_stale(detail: impl std::fmt::Display) -> Response {
    refuse(
        StatusCode::CONFLICT,
        "community.change_stale",
        format!(
            "this change envelope no longer describes the room — its roster, roles or \
             protocol moved since it was built ({detail}). Build a fresh one with \
             POST …/changes/envelope"
        ),
    )
}

// ─── Gates ──────────────────────────────────────────────────────────────────

/// Every WRITE: an owner session, never a delegate (the verb is on the
/// never-list — checked before any existence read so a delegate learns
/// nothing), and the declared-conformance gate a federation-wire write needs.
async fn write_preamble(st: &ChatState, headers: &HeaderMap) -> Result<Owner, Response> {
    let owner = require_owner(st, headers).await?;
    if let Some(r) = require_verb(
        &owner,
        CapabilityVerb::ChatAuthor,
        "community.delegate_may_not_author",
    ) {
        return Err(r);
    }
    if let Some(r) = crate::conformance::require_op(&st.engine, CapabilityVerb::ChatCreate).await {
        return Err(r);
    }
    Ok(owner)
}

/// Every READ: an owner session, or a delegate granted `chat_read`.
async fn read_preamble(st: &ChatState, headers: &HeaderMap) -> Result<Owner, Response> {
    let owner = require_owner(st, headers).await?;
    if let Some(r) = require_verb(
        &owner,
        CapabilityVerb::ChatRead,
        "community.delegation_denied",
    ) {
        return Err(r);
    }
    Ok(owner)
}

/// The owner's fed-ID pen for this request — the person signs every roster row.
async fn pen(
    st: &ChatState,
    headers: &HeaderMap,
    owner: &Owner,
) -> Result<OwnerSignerCapsule, Response> {
    crate::owner_signer_capsule::acquire(
        &st.engine,
        bearer_of(headers),
        &owner.key_id,
        st.user_seed_dir.clone(),
    )
    .await
    .map_err(|e| {
        refuse(
            StatusCode::FORBIDDEN,
            "community.author_signer_unavailable",
            format!(
                "a room's roster is signed by the person who changes it, and this node cannot \
                 wield that identity right now: {e}"
            ),
        )
    })
}

/// The member must be a CONTACT whose live grant covers `chat:` — the same
/// rule `POST /v1/chat` applies (`contacts_chat::start_chat`), for the same
/// reason: a member this node does not replicate chat to is in a room whose
/// messages never reach them.
async fn require_contact(st: &ChatState, owner: &Owner, key_id: &str) -> Result<(), Response> {
    todo!("0.6 rev1: require_contact used a substrate API that is gone ([E0277] can't compare &std::string::String with (): no implementation for &std::string::String == ())")
}

// ─── The room, as the fold sees it ──────────────────────────────────────────

/// A room: its record (identity, name, protocol, tier) and its ACTIVE roster
/// by the fold. The record's own `members` is never consulted for membership.
struct Room {
    record: Community,
    roster: Vec<CommunityMember>,
    tier: Tier,
}

impl Room {
    fn id(&self) -> &str {
        &self.record.community_key_id
    }

    fn is_pair(&self) -> bool {
    todo!("0.6 rev1: is_pair used a substrate API that is gone ([E0277] the trait bound (): std::str::pattern::Pattern is not satisfied: the trait FnMut(char) is not implemented for ())")
}

    fn member(&self, key_id: &str) -> Option<&CommunityMember> {
        self.roster.iter().find(|m| m.key_id == key_id)
    }

    fn is_founder(&self, key_id: &str) -> bool {
        self.member(key_id)
            .is_some_and(|m| m.role.as_deref() == Some(MEMBER_ROLE_FOUNDER))
    }

    fn founders(&self) -> Vec<String> {
        self.roster
            .iter()
            .filter(|m| m.role.as_deref() == Some(MEMBER_ROLE_FOUNDER))
            .map(|m| m.key_id.clone())
            .collect()
    }

    /// Would removing (or demoting) `key_id` leave a room with members and no
    /// founder? A founderless room has no authority root, so under
    /// `founder_only` nobody could ever change it again and no named moderator
    /// exists (CC 4.5.4) — the reason edge refuses to BUILD one.
    fn orphans_if_gone(&self, key_id: &str) -> bool {
        self.is_founder(key_id) && self.founders().len() == 1 && self.roster.len() > 1
    }
}

async fn load_room(st: &ChatState, community_id: &str) -> Result<Option<Room>, Response> {
    let dir = st.engine.federation_directory();
    let Some(record) = dir
        .lookup_community(community_id)
        .await
        .map_err(|e| store_unavailable(format!("lookup_community: {e:#}")))?
    else {
        return Ok(None);
    };
    let roster = active_roster(&*dir, &record)
        .await
        .map_err(store_unavailable)?;
    let tier = Tier::of(&record);
    Ok(Some(Room {
        record,
        roster,
        tier,
    }))
}

/// The room, or `community.not_found` — for a room that does not exist AND for
/// one the caller is not active in.
async fn load_room_as_member(
    st: &ChatState,
    owner: &Owner,
    community_id: &str,
) -> Result<Room, Response> {
    match load_room(st, community_id).await? {
        Some(room) if room.member(&owner.key_id).is_some() => Ok(room),
        _ => Err(not_found(community_id)),
    }
}

/// The next roster instant for `room`: now, at persist's resolution, and
/// strictly after every event already on either plane. The fold orders by
/// `effective_at` and a removal wins a tie — so a re-add in the same
/// millisecond as a removal would be written and silently lose. The revocation
/// door refuses a future-dated instant, so this waits for the clock rather
/// than stepping past it.
/// The instant of the room's latest roster event, if any.
async fn latest_event_instant(
    dir: &dyn FederationDirectory,
    room: &str,
) -> Result<Option<chrono::DateTime<chrono::Utc>>, String> {
    let widenings = dir
        .list_community_membership_widenings_for(room)
        .await
        .map_err(|e| format!("list widenings: {e:#}"))?;
    let revocations = dir
        .list_community_membership_revocations_for(room)
        .await
        .map_err(|e| format!("list revocations: {e:#}"))?;
    Ok(widenings
        .iter()
        .map(|w| w.effective_at)
        .chain(revocations.iter().map(|r| r.effective_at))
        .max())
}

async fn next_event_instant(
    dir: &dyn FederationDirectory,
    room: &str,
) -> Result<chrono::DateTime<chrono::Utc>, String> {
    let latest = latest_event_instant(dir, room).await?;
    for _ in 0..20 {
        let now = to_ms(chrono::Utc::now());
        match latest {
            Some(l) if now <= l => {
                let wait = (l - now).num_milliseconds().clamp(0, 100) as u64 + 1;
                tokio::time::sleep(std::time::Duration::from_millis(wait)).await;
            }
            _ => return Ok(now),
        }
    }
    Err(format!(
        "the room's latest roster event ({latest:?}) is dated in the future — a peer's clock \
         is ahead; the next change can be written once that instant has passed"
    ))
}

// ─── The change, as a signed envelope ───────────────────────────────────────

/// One roster change. `leave` is not here: leaving is always your own act and
/// is never put to a quorum (FSD §1 rule 5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum ChangeOp {
    /// Widen the roster by one member.
    Add {
        key_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        role: Option<String>,
    },
    /// Remove a member (a revocation, which rotates the room's DEK).
    Remove { key_id: String },
    /// Change a member's role.
    Role { key_id: String, role: String },
    /// Remove every member: the room's terminal act.
    Dissolve,
}

impl ChangeOp {
    /// Canonical form: roles normalized, key ids trimmed — so the envelope
    /// two members sign is the same bytes whatever spelling a client sent.
    fn normalized(self) -> Self {
        match self {
            Self::Add { key_id, role } => Self::Add {
                key_id: key_id.trim().to_owned(),
                role: normalize_role(role.as_deref()),
            },
            Self::Remove { key_id } => Self::Remove {
                key_id: key_id.trim().to_owned(),
            },
            Self::Role { key_id, role } => Self::Role {
                key_id: key_id.trim().to_owned(),
                role: normalize_role(Some(&role)).unwrap_or_else(|| MEMBER_ROLE_MEMBER.to_owned()),
            },
            Self::Dissolve => Self::Dissolve,
        }
    }

    fn name(&self) -> &'static str {
        match self {
            Self::Add { .. } => "add",
            Self::Remove { .. } => "remove",
            Self::Role { .. } => "role",
            Self::Dissolve => "dissolve",
        }
    }

    /// Does this change touch only non-founder seats? The one case an
    /// appointed moderator's signature authorizes under `founder_only`.
    fn touches_only_plain_members(&self, room: &Room) -> bool {
        match self {
            Self::Add { role, .. } => role.as_deref() != Some(MEMBER_ROLE_FOUNDER),
            Self::Remove { key_id } => !room.is_founder(key_id),
            Self::Role { .. } | Self::Dissolve => false,
        }
    }

    /// The target of a removal, which a unanimous room does not wait on.
    fn removal_target(&self) -> Option<&str> {
        match self {
            Self::Remove { key_id } => Some(key_id),
            _ => None,
        }
    }
}

/// The roster after `op`, as `(key_id, role)`.
fn roster_after(room: &Room, op: &ChangeOp) -> Vec<(String, Option<String>)> {
    let mut out: Vec<(String, Option<String>)> = room
        .roster
        .iter()
        .map(|m| (m.key_id.clone(), m.role.clone()))
        .collect();
    match op {
        ChangeOp::Add { key_id, role } => out.push((key_id.clone(), role.clone())),
        ChangeOp::Remove { key_id } => out.retain(|(k, _)| k != key_id),
        ChangeOp::Role { key_id, role } => {
            for (k, r) in &mut out {
                if k == key_id {
                    *r = normalize_role(Some(role));
                }
            }
        }
        ChangeOp::Dissolve => out.clear(),
    }
    out
}

fn roster_json(roster: &[(String, Option<String>)]) -> serde_json::Value {
    serde_json::Value::Array(
        roster
            .iter()
            .map(|(k, r)| serde_json::json!({ "key_id": k, "role": role_token(r.as_deref()) }))
            .collect(),
    )
}

/// The canonical change envelope: persist's own membership-change payload
/// (`build_membership_change_envelope` — the prior roster BY THE FOLD, the new
/// roster, the protocol, and the `supersedes.prior_member_key_ids`
/// anti-replay binding verify checks) plus a `community_change` member naming
/// the op and binding the prior and new ROLES, which persist's payload does
/// not carry. Every signer signs the JCS bytes of the whole object.
async fn build_change(
    st: &ChatState,
    room: &Room,
    op: &ChangeOp,
    at: Option<chrono::DateTime<chrono::Utc>>,
) -> Result<serde_json::Value, Response> {
    // The instant the change's rows carry. Pinned here, once, because every
    // signer signs the rows and a row's signed bytes include it (persist v49).
    let at = match at {
        Some(t) => t,
        None => next_event_instant(st.engine.federation_directory().as_ref(), room.id())
            .await
            .map_err(write_failed)?,
    };
    let new_roster = roster_after(room, op);
    let new_ids: Vec<String> = new_roster.iter().map(|(k, _)| k.clone()).collect();
    // The room's own protocol, carried through unchanged. `quorum:M/N` reads M
    // as ABSOLUTE and N as documentary (CC 4.4.3.4.2.1; persist v49.0.0's
    // evaluator ignores N), so adding a member to a 2-of-3 room leaves it a
    // "two signatures" room. Before v49 verify refused an N that did not match
    // the roster, and the server rewrote the protocol to a strict majority of
    // the new size — a rule change no member decided.
    let protocol = Some(room.record.consensus_protocol.clone());
    let mut env = st
        .engine
        .federation_directory()
        .build_membership_change_envelope(
            room.tier.cohort(),
            room.id(),
            &new_ids,
            false,
            protocol.as_deref(),
        )
        .await
        .map_err(|e| store_unavailable(format!("build_membership_change_envelope: {e:#}")))?;
    let prior: Vec<(String, Option<String>)> = room
        .roster
        .iter()
        .map(|m| (m.key_id.clone(), m.role.clone()))
        .collect();
    if let Some(obj) = env.as_object_mut() {
        obj.insert(
            "community_change".to_owned(),
            serde_json::json!({
                "op": op,
                "tier": room.tier.as_str(),
                "prior_roster": roster_json(&prior),
                "new_roster": roster_json(&new_roster),
                "row_at": at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            }),
        );
    }
    Ok(env)
}

fn signing_bytes(env: &serde_json::Value) -> Result<Vec<u8>, Response> {
    crate::gone::verify::jcs::canonicalize(env)
        .map_err(|e| write_failed(format!("canonicalize the change envelope: {e}")))
}

/// A row a change writes, before anyone signs it.
enum PlannedRow {
    Widening {
        member: String,
        role: Option<String>,
    },
    Revocation {
        member: String,
        reason: &'static str,
    },
}

/// The rows `op` writes, in the order `apply_change` writes them. Pure over
/// the room and the op, so every signer derives the same list.
fn planned_rows(room: &Room, op: &ChangeOp) -> Vec<PlannedRow> {
    match op {
        ChangeOp::Add { key_id, role } => vec![PlannedRow::Widening {
            member: key_id.clone(),
            role: role.clone(),
        }],
        ChangeOp::Role { key_id, role } => vec![PlannedRow::Widening {
            member: key_id.clone(),
            role: normalize_role(Some(role)),
        }],
        ChangeOp::Remove { key_id } => vec![PlannedRow::Revocation {
            member: key_id.clone(),
            reason: "removed",
        }],
        // Founders last: a room's last founder cannot leave while others remain.
        ChangeOp::Dissolve => {
            let (founders, rest): (Vec<_>, Vec<_>) =
                room.roster.iter().partition(|m| room.is_founder(&m.key_id));
            rest.into_iter()
                .chain(founders)
                .map(|m| PlannedRow::Revocation {
                    member: m.key_id.clone(),
                    reason: "dissolved",
                })
                .collect()
        }
    }
}

/// The instant a change's rows carry, pinned in the envelope when it is built
/// (`community_change.row_at`) so every signer signs the same bytes.
fn row_at(env: &serde_json::Value) -> Result<chrono::DateTime<chrono::Utc>, Response> {
    env.get("community_change")
        .and_then(|c| c.get("row_at"))
        .and_then(serde_json::Value::as_str)
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .map(|t| t.with_timezone(&chrono::Utc))
        .ok_or_else(|| malformed("change_envelope.community_change.row_at is missing"))
}

/// Sign every planned row with `signer`, through edge's own row builders — the
/// same builders `put_widening` / `put_revocation` write with, so a
/// co-signature is over exactly the bytes the door checks. The signer is not
/// part of the signed envelope, which is what lets a second signer's scrub be
/// a co-signature on the first signer's row.
async fn sign_rows(
    dir: &dyn FederationDirectory,
    room: &str,
    rows: &[PlannedRow],
    at: chrono::DateTime<chrono::Utc>,
    signer: &crate::gone::edge::identity::LocalSigner,
) -> Result<Vec<RowSignature>, String> {
    todo!("0.6 rev1: sign_rows used a substrate API that is gone ([E0061] this function takes 0 arguments but 6 arguments were supplied)")
}

/// The caller's own signature on a change — bound hybrid (ML-DSA-65 over
/// `bytes ‖ ed25519_sig`) over the envelope, the shape verify's threshold
/// primitive counts — and over every row the change writes.
async fn sign_change(
    st: &ChatState,
    room: &Room,
    op: &ChangeOp,
    pen: &OwnerSignerCapsule,
    env: &serde_json::Value,
) -> Result<ChangeSignature, Response> {
    todo!("0.6 rev1: sign_change used a substrate API that is gone ([E0061] this function takes 0 arguments but 3 arguments were supplied)")
}

/// A submitted envelope, checked against the room AS IT IS NOW: rebuilt from
/// its own `op` and compared whole. Anything that moved — a member, a role,
/// the protocol — makes it stale; this is the anti-replay binding for the
/// parts persist's `supersedes` block does not cover (roles, the op itself).
async fn check_envelope_current(
    st: &ChatState,
    room: &Room,
    env: &serde_json::Value,
) -> Result<ChangeOp, Response> {
    let op: ChangeOp = env
        .get("community_change")
        .and_then(|c| c.get("op"))
        .cloned()
        .ok_or_else(|| malformed("change_envelope.community_change.op is missing"))
        .and_then(|v| serde_json::from_value(v).map_err(|e| malformed(format!("op: {e}"))))?;
    if env.get("family_key_id").and_then(serde_json::Value::as_str) != Some(room.id()) {
        return Err(change_stale("it names a different room"));
    }
    let at = row_at(env)?;
    // A roster event written after this change was built moves the room; the
    // change's rows, dated before it, would land out of order.
    let latest = latest_event_instant(st.engine.federation_directory().as_ref(), room.id())
        .await
        .map_err(store_unavailable)?;
    if latest.is_some_and(|l| l >= at) {
        return Err(change_stale(
            "a roster event landed after this change was built",
        ));
    }
    let expected = build_change(st, room, &op, Some(at)).await?;
    if &expected != env {
        return Err(change_stale("the rebuilt envelope differs"));
    }
    Ok(op)
}

/// How far the signatures on a change get toward the room's protocol.
struct Tally {
    valid: usize,
    required: usize,
    eligible: BTreeSet<String>,
    protocol: String,
}

impl Tally {
    fn met(&self) -> bool {
        self.valid >= self.required
    }
}

/// **Who may authorize `op` in `room`, and how many of them signed.**
///
/// | protocol | eligible signers | required |
/// |---|---|---|
/// | `founder_only` | active founders (+ appointed `moderate` duty holders, for a plain-member add/remove) | 1 |
/// | `unanimous` | every active member except a removal's own target | all of them |
/// | `majority` | every active member | strict majority |
/// | `quorum:M/N` | every active member | M (persist re-verifies on apply) |
///
/// Counted by verify's `verify_threshold_signatures` over the eligible
/// members' REGISTERED hybrid pubkeys: distinct signers only, both halves
/// required, a signature by anyone not eligible silently not counted.
async fn tally(
    st: &ChatState,
    room: &Room,
    op: &ChangeOp,
    env: &serde_json::Value,
    signatures: &[ThresholdSignature],
) -> Result<Tally, Response> {
    todo!("0.6 rev1: tally used a substrate API that is gone ([E0061] this function takes 4 arguments but 3 arguments were supplied)")
}

// ─── Applying an authorized change ──────────────────────────────────────────

/// Write one widening through persist's REPLICATED door. Not the local
/// `add_community_member`: that door no-ops when the member is already active
/// at the instant (so a role change could never be written), and after a
/// quorum re-baseline it would see the member on the new record and write
/// nothing a peer can fold. The protocol was enforced before this is reached
/// (the door itself checks only the signature — CIRISPersist#908).
async fn put_widening(
    dir: &dyn FederationDirectory,
    room: &str,
    member_key_id: &str,
    role: Option<&str>,
    at: chrono::DateTime<chrono::Utc>,
    pen: &OwnerSignerCapsule,
    cosignatures: Vec<crate::gone::persist::federation::types::RosterCosignature>,
) -> Result<(), Response> {
    todo!("0.6 rev1: put_widening used a substrate API that is gone ([E0061] this function takes 0 arguments but 6 arguments were supplied)")
}

/// Write one revocation through persist's door (rotates the room's DEK in the
/// same transaction). Direct, not edge's `revoke_community_member`: that helper
/// skips the write when the fold already lacks the member, which after a
/// quorum re-baseline is every removal — and the peers, who hold the old
/// record, would never learn of it.
async fn put_revocation(
    dir: &dyn FederationDirectory,
    room: &str,
    member_key_id: &str,
    at: chrono::DateTime<chrono::Utc>,
    reason: &str,
    pen: &OwnerSignerCapsule,
    cosignatures: Vec<crate::gone::persist::federation::types::RosterCosignature>,
) -> Result<(), String> {
    todo!("0.6 rev1: put_revocation used a substrate API that is gone ([E0061] this function takes 0 arguments but 6 arguments were supplied)")
}

/// Apply an AUTHORIZED change, signed by the caller's pen. Returns the room's
/// roster after the change, by the fold.
async fn apply_change(
    st: &ChatState,
    room: &Room,
    op: &ChangeOp,
    env: &serde_json::Value,
    signatures: &[ChangeSignature],
    pen: &OwnerSignerCapsule,
) -> Result<Vec<CommunityMember>, Response> {
    todo!("0.6 rev1: apply_change used a substrate API that is gone ([E0609] no field key_id on type &Arc<edge::identity::LocalSigner>: unknown field)")
}

/// The preconditions of `op` that do not depend on who signs it.
async fn precheck(
    st: &ChatState,
    owner: &Owner,
    room: &Room,
    op: &ChangeOp,
) -> Result<(), Response> {
    if room.is_pair() {
        return Err(pair_room_fixed(room.id()));
    }
    match op {
        ChangeOp::Add { key_id, .. } => {
            if key_id.is_empty() {
                return Err(malformed("key_id must be a non-empty federation key id"));
            }
            if room.member(key_id).is_some() {
                return Err(already_member(key_id));
            }
            require_contact(st, owner, key_id).await?;
        }
        ChangeOp::Remove { key_id } => {
            if room.member(key_id).is_none() {
                return Err(not_a_member(key_id));
            }
            if room.orphans_if_gone(key_id) {
                return Err(last_founder(key_id));
            }
        }
        ChangeOp::Role { key_id, role } => {
            if room.member(key_id).is_none() {
                return Err(not_a_member(key_id));
            }
            if role.as_str() != MEMBER_ROLE_FOUNDER && room.orphans_if_gone(key_id) {
                return Err(last_founder(key_id));
            }
        }
        // Persist v61 dissolves a community by a cosigned `withdraws` of its roster
        // record (CC 4.4.3.2.8), and revocations one member at a time cannot reach
        // it past two. Until that door is here, say so rather than half-do it.
        ChangeOp::Dissolve if room.roster.len() > 1 => {
            return Err(not_authorized(
                &room.record.consensus_protocol,
                "dissolving a room with other members isn't available yet; members can leave",
            ));
        }
        ChangeOp::Dissolve => {}
    }
    Ok(())
}

fn member_json(m: &CommunityMember) -> serde_json::Value {
    serde_json::json!({
        "key_id": m.key_id,
        "role": role_token(m.role.as_deref()),
        "joined_at": m.joined_at.to_rfc3339(),
    })
}

fn applied(room: &Room, op: &ChangeOp, roster: &[CommunityMember]) -> Response {
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "community_id": room.id(),
            "op": op.name(),
            "applied": true,
            "members": roster.iter().map(member_json).collect::<Vec<_>>(),
        })),
    )
        .into_response()
}

/// A direct roster route: the caller's own signature is the only one offered.
/// Enough under `founder_only` (for a founder) and in any room where one
/// signature meets the protocol; otherwise the answer is
/// `community.quorum_pending` WITH the envelope and the caller's signature, so
/// the client can collect the rest through `…/changes/cosign` and finish with
/// `…/changes/assemble`.
async fn direct_change(
    st: &ChatState,
    headers: &HeaderMap,
    owner: &Owner,
    room: Room,
    op: ChangeOp,
) -> Response {
    if let Err(r) = precheck(st, owner, &room, &op).await {
        return r;
    }
    let pen = match pen(st, headers, owner).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let env = match build_change(st, &room, &op, None).await {
        Ok(e) => e,
        Err(r) => return r,
    };
    let mine = match sign_change(st, &room, &op, &pen, &env).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let sigs = vec![mine];
    let t = match tally(st, &room, &op, &env, &thresholds(&sigs)).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    if !t.eligible.contains(&owner.key_id) {
        return not_authorized(
            &t.protocol,
            format!(
                "{:?} cannot authorize a {} here — the eligible signers are {:?}",
                owner.key_id,
                op.name(),
                t.eligible
            ),
        );
    }
    if !t.met() {
        return quorum_pending(&t, &env, &sigs);
    }
    match apply_change(st, &room, &op, &env, &sigs, &pen).await {
        Ok(roster) => applied(&room, &op, &roster),
        Err(r) => r,
    }
}

fn quorum_pending(t: &Tally, env: &serde_json::Value, sigs: &[ChangeSignature]) -> Response {
    use base64::Engine as _;
    let bytes = crate::gone::verify::jcs::canonicalize(env).unwrap_or_default();
    refuse_with(
        StatusCode::CONFLICT,
        "community.quorum_pending",
        format!(
            "{} of {} required signature(s) under {} — collect the rest with \
             POST …/changes/cosign on each signer's node, then POST …/changes/assemble",
            t.valid, t.required, t.protocol
        ),
        serde_json::json!({
            "change_envelope": env,
            "signing_bytes_base64": base64::engine::general_purpose::STANDARD.encode(bytes),
            "signatures": sigs,
            "valid": t.valid,
            "required": t.required,
            "eligible_signers": t.eligible,
            "consensus_protocol": t.protocol,
        }),
    )
}

// ─── Routes ─────────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct CreateRequest {
    name: String,
    #[serde(default)]
    members: Vec<String>,
    #[serde(default)]
    tier: Option<String>,
    #[serde(default)]
    consensus_protocol: Option<String>,
}

/// `POST /v1/communities` — found a room. The caller is its founder; each
/// initial member must be a contact whose grant covers `chat:`. A member named
/// at CREATE is on the record, which every reader — persist's admission
/// included — sees; a member added later is on the widening plane.
async fn create_community(
    State(st): State<ChatState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    todo!("0.6 rev1: create_community used a substrate API that is gone ([E0061] this function takes 0 arguments but 5 arguments were supplied)")
}

/// The room as the client renders it. `detail` adds the appointed moderators
/// and the plane counts.
async fn room_json(st: &ChatState, room: &Room, owner: &Owner, detail: bool) -> serde_json::Value {
    todo!("0.6 rev1: room_json used a substrate API that is gone ([E0061] this function takes 4 arguments but 3 arguments were supplied)")
}

#[derive(Debug, Deserialize)]
struct ListQuery {
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    after: Option<String>,
}

/// `GET /v1/communities` — every room the caller is ACTIVE in, pair rooms
/// included, by the fold. Candidates come from ONE member-indexed read:
/// persist's `list_communities_for_member` names the rooms whose record lists
/// the caller AND the rooms a widening seated them in
/// (`federation_community_membership_widenings_by_member`, V151) — then each
/// is judged by the fold, so a removed member's room drops out and an added
/// member's room appears. (Until 0.5.245 this also walked the WHOLE widening
/// plane per request to find the caller's widenings — every member's, every
/// room's — which the member index already answers: steward 2026-11-01, route
/// on the field we route on.)
async fn list_communities(
    State(st): State<ChatState>,
    headers: HeaderMap,
    Query(q): Query<ListQuery>,
) -> Response {
    let owner = match read_preamble(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let dir = st.engine.federation_directory();
    let ids: BTreeSet<String> = match dir.list_communities_for_member(&owner.key_id).await {
        Ok(v) => v.into_iter().map(|c| c.community_key_id).collect(),
        Err(e) => return store_unavailable(format!("list_communities_for_member: {e:#}")),
    };
    let limit = q
        .limit
        .unwrap_or(DEFAULT_LIST_LIMIT)
        .clamp(1, MAX_LIST_LIMIT);
    let mut out: Vec<serde_json::Value> = Vec::new();
    let mut resume: Option<String> = None;
    for id in ids
        .iter()
        .filter(|id| q.after.as_deref().is_none_or(|a| id.as_str() > a))
    {
        let room = match load_room(&st, id).await {
            Ok(Some(r)) => r,
            Ok(None) => continue,
            Err(r) => return r,
        };
        if room.member(&owner.key_id).is_none() {
            continue;
        }
        if out.len() == limit {
            resume = out
                .last()
                .and_then(|v| v["community_id"].as_str())
                .map(str::to_owned);
            break;
        }
        out.push(room_json(&st, &room, &owner, false).await);
    }
    let total = out.len();
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "communities": out,
            "total": total,
            "resume": resume,
        })),
    )
        .into_response()
}

/// `GET /v1/communities/{id}` — record + effective roster + roles + appointed
/// moderators. `community.not_found` for a non-member.
async fn read_community(
    State(st): State<ChatState>,
    headers: HeaderMap,
    Path(community_id): Path<String>,
) -> Response {
    let owner = match read_preamble(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    match load_room_as_member(&st, &owner, &community_id).await {
        Ok(room) => (
            StatusCode::OK,
            Json(room_json(&st, &room, &owner, true).await),
        )
            .into_response(),
        Err(r) => r,
    }
}

/// `POST /v1/communities/{id}/members` — widen the roster by one. Since
/// persist v52 the widening follows the joiner's acceptance, so this invites.
async fn add_member(
    st: State<ChatState>,
    headers: HeaderMap,
    community_id: Path<String>,
    body: axum::body::Bytes,
) -> Response {
    // An ALIAS for `…/invites` since persist v52 (`FSD/MEMBERSHIP_INVITES.md`
    // §3): a contact grant is OUR consent toward them, not theirs to join, so
    // the route invites and answers 202 `{state: "invited", proposal_id}`.
    invite(st, headers, community_id, body).await
}

#[derive(Deserialize)]
struct InviteRequest {
    key_id: String,
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    expires_in_days: Option<i64>,
}

/// The most people a room seats. 0.5.246 held rooms to two people until a
/// newcomer could read the room's history at their seat and members'
/// approvals combined in the mesh. 0.5.247 carries both (CC C559's seat door,
/// [`crate::room_seat`]; persist's cosign hold, `cosign_seat` below), but the
/// room gate (harness/native `big_room`, 2026-11-14) was red at three people:
/// a late joiner's bodies stayed unopened in one run of two, edge's puller not
/// fetching again after its holders were retired. Eric's gate rule: any red,
/// the limit stays. Lifting it is this one number (the LTS bound is 100, the
/// mesh edge v45.1.0 serves), with client 0.5.242's decisions reader.
///
/// 0.5.254 (Eric, 2026-11-22): SIX. The gate that held it at two was the star
/// ladder (a real room: only the founder knows each member), red at the third
/// person on 2026-11-15. Re-run on this tree (edge v45.1.9 / persist v61.4.3,
/// `ROOM_N=6 ROOM_CONTACTS=star ROOM_LIMIT=none`): 2/2 PASS, seats 5–28 s,
/// every person reading everything within 78 s, takedown and reversal
/// everywhere within 33 s. Six is what was proven; a larger limit waits for a
/// larger star ladder. Client 0.5.242 renders `community.room_full`.
pub const MAX_ROOM_PEOPLE: usize = 6;

/// Per-room limits a TEST set, by id: `Some(n)` holds that room to `n`
/// people, `None` lifts the limit. No production path writes here.
fn room_limit_overrides() -> &'static std::sync::Mutex<BTreeMap<String, Option<usize>>> {
    static R: std::sync::OnceLock<std::sync::Mutex<BTreeMap<String, Option<usize>>>> =
        std::sync::OnceLock::new();
    R.get_or_init(Default::default)
}

/// The room's people limit: [`MAX_ROOM_PEOPLE`], or a test's override for
/// it (`None` = no limit).
fn max_people_of(room_id: &str) -> Option<usize> {
    room_limit_overrides()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(room_id)
        .copied()
        .unwrap_or_else(default_room_limit)
}

/// The limit a room is born with: [`MAX_ROOM_PEOPLE`]. A test-anchor build
/// under `CIRIS_TESTING_MODE=true` reads `CIRIS_TEST_ROOM_LIMIT` (a number,
/// or `none` for no limit) instead, so the room ladder (harness/native
/// `big_room`) runs on the ordinary test-anchor binary rather than a patched
/// build. A production build has no such reader: the `cfg` removes it.
fn default_room_limit() -> Option<usize> {
    #[cfg(feature = "test-anchor")]
    {
        static L: std::sync::OnceLock<Option<Option<usize>>> = std::sync::OnceLock::new();
        if let Some(limit) = *L.get_or_init(|| {
            if std::env::var("CIRIS_TESTING_MODE").as_deref() != Ok("true") {
                return None;
            }
            match std::env::var("CIRIS_TEST_ROOM_LIMIT").ok()?.trim() {
                "none" => Some(None),
                n => n.parse::<usize>().ok().filter(|n| *n >= 2).map(Some),
            }
        }) {
            return limit;
        }
    }
    Some(MAX_ROOM_PEOPLE)
}

/// Lift the people limit for ONE room, in a test.
#[doc(hidden)]
pub fn lift_room_limit_for_tests(room_id: &str) {
    room_limit_overrides()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(room_id.to_owned(), None);
}

/// Hold ONE room to `max` people, in a test of the full-room refusal.
#[doc(hidden)]
pub fn set_room_limit_for_tests(room_id: &str, max: usize) {
    room_limit_overrides()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(room_id.to_owned(), Some(max));
}

/// The refusal a full room answers with, at either door.
fn room_full(max: usize, members: usize, open: usize) -> Response {
    // At two the refusal keeps 0.5.246's id and sentence, which every
    // released client renders; any other limit says the room is full.
    let (reason_id, says) = if max == 2 {
        (
            "community.two_people_only",
            "A room holds two people for now.",
        )
    } else {
        ("community.room_full", "This room is full.")
    };
    refuse_with(
        StatusCode::CONFLICT,
        reason_id,
        says,
        serde_json::json!({
            "max_people": max,
            "members": members,
            "open_invitations": open,
        }),
    )
}

/// `POST /v1/communities/{id}/invites` — invite `key_id` into the room.
///
/// One inviter: a founder under `founder_only` (persist refuses any other
/// proposer there; repeated here so the refusal is the room's own
/// `community.not_authorized`), any active member otherwise. A contact grant
/// is NOT required: an invitation reaches a stranger's nodes under first
/// contact (CIRISEdge#756, CC rc6 3.1.3.2 — readable "without that node
/// holding the group's roster"), and the invitee's acceptance is their own.
/// A pair room's roster is its identity: its invitation is `POST /v1/chat`.
async fn invite(
    State(st): State<ChatState>,
    headers: HeaderMap,
    Path(community_id): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    todo!("0.6 rev1: invite used a substrate API that is gone ([E0061] this function takes 0 arguments but 7 arguments were supplied)")
}

/// `GET /v1/communities/{id}/invites` — every invitation into the room, with
/// its state. Members only; a delegate granted `chat_read` may read. As for a
/// household, listing is when a `founder_only` room's accepted invitees are
/// seated if the bridge has not yet done it (the caller's own founder pen).
async fn list_invites(
    State(st): State<ChatState>,
    headers: HeaderMap,
    Path(community_id): Path<String>,
) -> Response {
    todo!("0.6 rev1: list_invites used a substrate API that is gone ([E0599] no associated function or constant named new found for struct MembershipWidener in the current scope: associated function or constan)")
}

/// `DELETE /v1/communities/{id}/invites/{proposal_id}` — the proposer
/// withdraws a pending invitation.
async fn withdraw_invite(
    State(st): State<ChatState>,
    headers: HeaderMap,
    Path((community_id, proposal_id)): Path<(String, String)>,
) -> Response {
    let owner = match write_preamble(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let room = match load_room_as_member(&st, &owner, &community_id).await {
        Ok(r) => r,
        Err(r) => return r,
    };
    let pen = match pen(&st, &headers, &owner).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let dir = st.engine.federation_directory();
    crate::membership_invites::withdraw(
        dir.as_ref(),
        room.tier.group_scope(),
        room.id(),
        &proposal_id,
        &pen,
    )
    .await
}

/// `DELETE /v1/communities/{id}/members/{key_id}` — remove a member. Naming
/// yourself is leaving, which is never put to a quorum.
async fn remove_member(
    State(st): State<ChatState>,
    headers: HeaderMap,
    Path((community_id, key_id)): Path<(String, String)>,
) -> Response {
    let owner = match write_preamble(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let room = match load_room_as_member(&st, &owner, &community_id).await {
        Ok(r) => r,
        Err(r) => return r,
    };
    if key_id.trim() == owner.key_id {
        return leave_room(&st, &headers, &owner, room).await;
    }
    let op = ChangeOp::Remove { key_id }.normalized();
    direct_change(&st, &headers, &owner, room, op).await
}

#[derive(Debug, Deserialize)]
struct RoleRequest {
    role: String,
}

/// `POST /v1/communities/{id}/members/{key_id}/role` — change a member's role.
/// Moderation stays a delegable DUTY (`delegates_to`), not a role; this is the
/// roster's `founder` / `member` / operator-defined word.
async fn change_role(
    State(st): State<ChatState>,
    headers: HeaderMap,
    Path((community_id, key_id)): Path<(String, String)>,
    body: axum::body::Bytes,
) -> Response {
    let owner = match write_preamble(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let room = match load_room_as_member(&st, &owner, &community_id).await {
        Ok(r) => r,
        Err(r) => return r,
    };
    let req: RoleRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return malformed(format!("expected {{\"role\": \"…\"}}: {e}")),
    };
    if req.role.trim().is_empty() {
        return malformed("role must be a non-empty word (founder, member, …)");
    }
    let op = ChangeOp::Role {
        key_id,
        role: req.role,
    }
    .normalized();
    direct_change(&st, &headers, &owner, room, op).await
}

/// `POST /v1/communities/{id}/leave` — remove yourself. Always your own act,
/// never put to a quorum; the last founder of a room with other members must
/// hand the role on first.
async fn leave_community(
    State(st): State<ChatState>,
    headers: HeaderMap,
    Path(community_id): Path<String>,
) -> Response {
    let owner = match write_preamble(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let room = match load_room_as_member(&st, &owner, &community_id).await {
        Ok(r) => r,
        Err(r) => return r,
    };
    leave_room(&st, &headers, &owner, room).await
}

async fn leave_room(st: &ChatState, headers: &HeaderMap, owner: &Owner, room: Room) -> Response {
    if room.is_pair() {
        return pair_room_fixed(room.id());
    }
    if room.orphans_if_gone(&owner.key_id) {
        return last_founder(&owner.key_id);
    }
    let pen = match pen(st, headers, owner).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let dir = st.engine.federation_directory();
    let at = match next_event_instant(dir.as_ref(), room.id()).await {
        Ok(t) => t,
        Err(e) => return write_failed(e),
    };
    if let Err(e) = put_revocation(
        dir.as_ref(),
        room.id(),
        &owner.key_id,
        at,
        "left",
        &pen,
        Vec::new(),
    )
    .await
    {
        return write_failed(e);
    }
    crate::compose::kick_replication("community member left");
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "community_id": room.id(),
            "op": "leave",
            "applied": true,
            "key_id": owner.key_id,
        })),
    )
        .into_response()
}

/// **A room stored under `founder_only` moves to `majority`** (CC 4.5.13; persist
/// v61 #1123). Above a family that protocol is refused, so such a room refuses
/// every event but a resignation until its one admissible new version lands. That
/// version changes the protocol and nothing else, and needs an active founder's
/// signature, so it runs on a node holding a founder's pen: a room with no founder
/// on this node waits for one who is. Returns how many rooms moved.
///
/// # Errors
/// The directory could not be read. One room's refusal is logged and skipped.
pub async fn escape_founder_only_rooms(
    engine: &std::sync::Arc<crate::gone::persist::prelude::Engine>,
    node_key_id: &str,
    seed_dir: std::path::PathBuf,
) -> Result<usize, String> {
    // 0.6: the room-membership producers this used are gone; the room port
    // brings it back. No room moves.
    let _ = (engine, node_key_id, seed_dir);
    tracing::info!("0.6: founder-only room escape not ported");
    Ok(0)
}

/// `DELETE /v1/communities/{id}` — dissolve: every active member revoked, the
/// room's DEK rotated on each, and nobody left who can change it.
///
/// Expressed on the revocation plane rather than as a terminal record
/// supersede, for two reasons at these pins: verify's membership-change
/// envelope refuses an empty roster (`quorum:M/0` is malformed —
/// `accord_genesis::quorum_threshold_from_envelope`), and a rewritten record
/// is a roster fork at every peer, while revocations replicate as their own
/// kind and every node folds them to the same empty room.
async fn dissolve_community(
    State(st): State<ChatState>,
    headers: HeaderMap,
    Path(community_id): Path<String>,
) -> Response {
    let owner = match write_preamble(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let room = match load_room_as_member(&st, &owner, &community_id).await {
        Ok(r) => r,
        Err(r) => return r,
    };
    direct_change(&st, &headers, &owner, room, ChangeOp::Dissolve).await
}

/// `POST /v1/communities/{id}/changes/envelope` `{op, key_id?, role?}` — build
/// the change for a quorum, pre-signed by the caller. Every other signer runs
/// `…/changes/cosign` on their OWN node (the signature is theirs, made by their
/// pen) and the caller finishes with `…/changes/assemble`.
async fn change_envelope(
    State(st): State<ChatState>,
    headers: HeaderMap,
    Path(community_id): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    let owner = match write_preamble(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let room = match load_room_as_member(&st, &owner, &community_id).await {
        Ok(r) => r,
        Err(r) => return r,
    };
    let op: ChangeOp = match serde_json::from_slice::<ChangeOp>(&body) {
        Ok(op) => op.normalized(),
        Err(e) => {
            return malformed(format!(
                "expected {{\"op\": \"add\"|\"remove\"|\"role\"|\"dissolve\", \"key_id\"?, \"role\"?}}: {e}"
            ))
        }
    };
    if let Err(r) = precheck(&st, &owner, &room, &op).await {
        return r;
    }
    // A FULL ROOM: an `add` past the room's limit is refused here as at the
    // invite route.
    if let (ChangeOp::Add { .. }, Some(max)) = (&op, max_people_of(room.id())) {
        if room.roster.len() >= max {
            return room_full(max, room.roster.len(), 0);
        }
    }
    // CONSENT TO JOIN: M of N members cannot stand in for the joiner — and
    // need not: the `add` widening this change writes is admitted by persist
    // only on the joiner's own live acceptance (`membership.awaiting_acceptance`
    // otherwise, at assemble).
    let pen = match pen(&st, &headers, &owner).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let env = match build_change(&st, &room, &op, None).await {
        Ok(e) => e,
        Err(r) => return r,
    };
    let mine = match sign_change(&st, &room, &op, &pen, &env).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let t = match tally(&st, &room, &op, &env, std::slice::from_ref(&mine.threshold)).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    use base64::Engine as _;
    let bytes = match signing_bytes(&env) {
        Ok(b) => b,
        Err(r) => return r,
    };
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "community_id": room.id(),
            "change_envelope": env,
            "signing_bytes_base64": base64::engine::general_purpose::STANDARD.encode(bytes),
            "signatures": [mine],
            "valid": t.valid,
            "required": t.required,
            "eligible_signers": t.eligible,
            "consensus_protocol": t.protocol,
        })),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
struct CosignRequest {
    change_envelope: serde_json::Value,
}

/// `POST /v1/communities/{id}/changes/cosign` `{change_envelope}` — this
/// node's OWNER signs a change someone else built, after checking it still
/// describes the room as this node folds it. Stateless: it returns the
/// signature, it stores nothing.
async fn change_cosign(
    State(st): State<ChatState>,
    headers: HeaderMap,
    Path(community_id): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    let owner = match write_preamble(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let room = match load_room_as_member(&st, &owner, &community_id).await {
        Ok(r) => r,
        Err(r) => return r,
    };
    let req: CosignRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return malformed(format!("expected {{\"change_envelope\": {{…}}}}: {e}")),
    };
    let op = match check_envelope_current(&st, &room, &req.change_envelope).await {
        Ok(op) => op,
        Err(r) => return r,
    };
    // CONSENT TO JOIN: co-signing an `add` is the group's decision; the
    // joiner's consent is persist's check at the widening's door.
    let pen = match pen(&st, &headers, &owner).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let sig = match sign_change(&st, &room, &op, &pen, &req.change_envelope).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "community_id": room.id(),
            "op": op.name(),
            "signature": sig,
        })),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
struct AssembleRequest {
    change_envelope: serde_json::Value,
    #[serde(default)]
    signatures: Vec<ChangeSignature>,
}

/// `POST /v1/communities/{id}/changes/assemble` `{change_envelope,
/// signatures}` — count the signatures against the room's protocol and, when
/// met, apply the change signed by the caller's pen.
async fn change_assemble(
    State(st): State<ChatState>,
    headers: HeaderMap,
    Path(community_id): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    let owner = match write_preamble(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let room = match load_room_as_member(&st, &owner, &community_id).await {
        Ok(r) => r,
        Err(r) => return r,
    };
    let req: AssembleRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            return malformed(format!(
                "expected {{\"change_envelope\": {{…}}, \"signatures\": […]}}: {e}"
            ))
        }
    };
    let op = match check_envelope_current(&st, &room, &req.change_envelope).await {
        Ok(op) => op,
        Err(r) => return r,
    };
    if let Err(r) = precheck(&st, &owner, &room, &op).await {
        return r;
    }
    // CONSENT TO JOIN: however many members signed, persist admits the
    // widening only on the joiner's acceptance (`put_widening` names it).
    let t = match tally(
        &st,
        &room,
        &op,
        &req.change_envelope,
        &thresholds(&req.signatures),
    )
    .await
    {
        Ok(t) => t,
        Err(r) => return r,
    };
    if t.valid == 0 {
        return not_authorized(
            &t.protocol,
            format!(
                "none of the {} signature(s) is a valid signature by an eligible signer ({:?})",
                req.signatures.len(),
                t.eligible
            ),
        );
    }
    if !t.met() {
        return quorum_pending(&t, &req.change_envelope, &req.signatures);
    }
    let pen = match pen(&st, &headers, &owner).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    match apply_change(&st, &room, &op, &req.change_envelope, &req.signatures, &pen).await {
        Ok(roster) => applied(&room, &op, &roster),
        Err(r) => r,
    }
}

// ─── The pending-decisions queue (CC #198 §5; 0.5.246) ────────────────────────
//
// One queue, per circle, of what the signed-in person has standing to decide.
// First kind: `quorum_cosign`, "approve X joining", opened only once X's own
// acceptance has landed here (persist refuses a widening before it, rather than
// holding it). Counts are the server's own `tally`, for display and routing:
// persist's door decides at assemble.
//
// In-mesh signing needs persist 61.3.0's `roster:pending:v1` /
// `roster:cosignature:v1` (CIRISPersist#1252, Eric's LTS ruling) carried by edge
// 45.1. Until that pin, an answer seats at once only where this one signature
// meets the room's rule; otherwise it is recorded here and the decision says it
// is waiting on the other members.

/// Each person's answers, keyed by (who answered, decision). Before 0.5.247 the
/// key was the decision alone, so on a node several people use, one person's
/// answer showed as everyone's `my_answer`. Still process memory: the durable,
/// signed answer is persist's `roster:cosignature:v1` (CIRISPersist#1252),
/// which arrives with the 61.4.0 adopt.
type AnswerKey = (String, String);
fn my_answers() -> &'static std::sync::Mutex<BTreeMap<AnswerKey, &'static str>> {
    static A: std::sync::OnceLock<std::sync::Mutex<BTreeMap<AnswerKey, &'static str>>> =
        std::sync::OnceLock::new();
    A.get_or_init(|| std::sync::Mutex::new(BTreeMap::new()))
}

/// What an approval did to a seat that needs more than one voice.
enum CosignedSeat {
    /// The room's rule is met: the widening landed and the person is seated.
    Landed,
    /// Held in the mesh (persist's cosign hold): `signers` voices so far.
    Held { signers: usize },
}

/// The open hold on seating `member` in `room`, if this node holds one: its
/// quorum key, proposer and event.
async fn open_seat_hold(
    dir: &dyn FederationDirectory,
    room: &str,
    member: &str,
) -> Result<
    Option<(
        String,
        String,
        crate::gone::persist::federation::group_plane::GroupSigned,
    )>,
    String,
> {
    use crate::gone::persist::federation::{cosign, group_plane::GroupSigned};
    let open = dir
        .list_open_cosign_receipts()
        .await
        .map_err(|e| format!("list_open_cosign_receipts: {e:#}"))?;
    for r in open.into_iter().filter(|r| r.group_key_id == room) {
        let Some(row) = dir
            .get_attestation(&r.quorum_key)
            .await
            .map_err(|e| format!("get_attestation({}): {e:#}", r.quorum_key))?
        else {
            continue;
        };
        let Ok(Some(read)) = cosign::read_row(&row) else {
            continue;
        };
        if let GroupSigned::CommunityWidening(w) = &read.event {
            if w.community_membership_widening.member_key_id == member {
                return Ok(Some((r.quorum_key, r.proposer_key_id, read.event)));
            }
        }
    }
    Ok(None)
}

/// **An approval of a seat, signed into the mesh** (0.5.247; persist 61.4.0's
/// cosign hold, CIRISPersist#1252, CC 3.3.4). The first approver proposes:
/// their widening goes to persist's local door, which holds it short of the
/// room's rule and mints the `cosign:pending:v1` row every member's node
/// receives. A later approver signs that same event with their own pen and
/// writes it as a `cosign:signature:v1` row. Persist's executor assembles the
/// widening wherever the signatures meet the rule; it lands as the ordinary
/// row. One person, one voice: a second approval by the proposer or a signer
/// adds nothing.
async fn cosign_seat(
    st: &ChatState,
    headers: &HeaderMap,
    owner: &Owner,
    item: &serde_json::Value,
) -> Result<CosignedSeat, Response> {
    todo!("0.6 rev1: cosign_seat used a substrate API that is gone ([E0599] no associated function or constant named new found for struct MembershipWidener in the current scope: associated function or constan)")
}

/// The id of a seat decision: stable across nodes, from the proposal row.
fn seat_decision_id(proposal_id: &str) -> String {
    format!("quorum_cosign:{proposal_id}")
}

async fn seat_decisions(
    st: &ChatState,
    owner: &Owner,
    only: Option<&str>,
) -> Result<Vec<serde_json::Value>, Response> {
    let dir = st.engine.federation_directory();
    let ids: BTreeSet<String> = dir
        .list_communities_for_member(&owner.key_id)
        .await
        .map_err(|e| store_unavailable(format!("list_communities_for_member: {e:#}")))?
        .into_iter()
        .map(|c| c.community_key_id)
        .filter(|id| only.is_none_or(|o| o == id))
        .collect();
    let answers = my_answers()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let mut out = Vec::new();
    for id in &ids {
        let Some(room) = load_room(st, id).await? else {
            continue;
        };
        if room.member(&owner.key_id).is_none() {
            continue;
        }
        let active: std::collections::HashSet<String> =
            room.roster.iter().map(|m| m.key_id.clone()).collect();
        let invites = crate::membership_invites::group_invites(
            dir.as_ref(),
            room.tier.group_scope(),
            room.id(),
            &active,
        )
        .await
        .map_err(store_unavailable)?;
        for (v, _) in invites {
            if v.state != crate::membership_invites::STATE_ACCEPTED {
                continue;
            }
            let op = ChangeOp::Add {
                key_id: v.invitee_key_id.clone(),
                role: v.role.clone(),
            };
            let t = tally(st, &room, &op, &serde_json::json!({}), &[]).await?;
            if !t.eligible.contains(&owner.key_id) {
                continue;
            }
            let did = seat_decision_id(&v.proposal_id);
            // A seat that needs more than one voice is one held act in the
            // mesh (persist's cosign hold), named by its proposer: the
            // inviter. Another member decides only once that act is held on
            // their node, so no approval opens a competing hold. Who signed
            // it is the durable answer.
            let mut signed_by: Vec<String> = Vec::new();
            if t.required > 1 {
                match open_seat_hold(dir.as_ref(), room.id(), &v.invitee_key_id)
                    .await
                    .map_err(store_unavailable)?
                {
                    Some((quorum_key, proposer, _)) => {
                        signed_by = dir
                            .list_cosign_signatures(&quorum_key)
                            .await
                            .map_err(|e| {
                                store_unavailable(format!("list_cosign_signatures: {e:#}"))
                            })?
                            .into_iter()
                            .map(|(k, _)| k)
                            .collect();
                        if !signed_by.contains(&proposer) {
                            signed_by.push(proposer);
                        }
                    }
                    None if owner.key_id != v.proposer_key_id => continue,
                    None => {}
                }
            }
            let my_answer = if signed_by.contains(&owner.key_id) {
                Some("approve")
            } else {
                answers.get(&(owner.key_id.clone(), did.clone())).copied()
            };
            out.push(serde_json::json!({
                "decision_id": did,
                "kind": "quorum_cosign",
                "circle": room.id(),
                "subject": v.invitee_key_id,
                "role": v.role,
                "proposed_by": v.proposer_key_id,
                "proposed_at": v.proposed_at,
                "expires_at": v.expires_at,
                "acceptance_id": v.reply_id,
                "consensus_protocol": t.protocol,
                "required": t.required,
                "eligible": t.eligible,
                "my_answer": my_answer,
                "signed": signed_by.len(),
                // Who signed, as key ids: the client draws one row per
                // signer (CIRISClient#313). The inviter who proposed the
                // hold is listed once; empty while nothing is held.
                "signed_by": signed_by,
                "reason_id": "decisions.quorum_cosign.approve_joining",
                "says": "Approve this person joining the room.",
            }));
        }
    }
    Ok(out)
}

/// The id of a deferral decision: the request row's own id.
const DEFERRAL_DECISION_PREFIX: &str = "deferral:";

/// **The agent's pending deferrals, for the node's owner** (0.5.247; Eric
/// 2026-11-13). The seated Wise Authority on a node is its owner (2026-10-22),
/// so a `deferral:request:v1` this node's agent signed, with no response yet,
/// is the owner's to answer, on the same one queue as everything else they
/// decide (CC #198 §5, Eric 2026-11-02). `owner` is the node's owner by
/// construction (`read_preamble`). The answer signs
/// `deferral:response:{approved|rejected}:v1` with their own pen.
async fn deferral_decisions(
    st: &ChatState,
    owner: &Owner,
    only: Option<&str>,
) -> Result<Vec<serde_json::Value>, Response> {
    // 0.6 rev1: agent deferrals are deleted (not day one); none are ever open.
    let _ = (st, owner, only);
    Ok(Vec::new())
}

#[derive(Deserialize, Default)]
struct DecisionsQuery {
    #[serde(default)]
    circle: Option<String>,
}

/// `GET /v1/self/decisions?circle=` — what the signed-in person can decide.
async fn list_decisions(
    State(st): State<ChatState>,
    headers: HeaderMap,
    Query(q): Query<DecisionsQuery>,
) -> Response {
    let owner = match read_preamble(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let seats = seat_decisions(&st, &owner, q.circle.as_deref()).await;
    let deferrals = deferral_decisions(&st, &owner, q.circle.as_deref()).await;
    match seats.and_then(|mut s| {
        s.extend(deferrals?);
        Ok(s)
    }) {
        Ok(items) => (
            StatusCode::OK,
            Json(serde_json::json!({ "decisions": items, "count": items.len() })),
        )
            .into_response(),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
struct AnswerBody {
    answer: String,
    /// A deferral that proposes an identity amendment: the SHA-256 of the
    /// exact text the owner approves (`agent_deferral::sign_deferral_response`).
    #[serde(default)]
    amendment_digest: Option<String>,
}

/// `POST /v1/self/decisions/{id}/answer {answer: "approve"|"decline"}`.
async fn answer_decision(
    State(st): State<ChatState>,
    headers: HeaderMap,
    Path(decision_id): Path<String>,
    Json(b): Json<AnswerBody>,
) -> Response {
    todo!("0.6 rev1: answer_decision used a substrate API that is gone ([E0599] no associated function or constant named new found for struct MembershipWidener in the current scope: associated function or constan)")
}

/// The community routes, merged into the chat router (same state, same owner
/// gate, same signer) — see `contacts_chat::router`.
pub(crate) fn routes() -> Router<ChatState> {
    use axum::routing::{delete, get, post};
    Router::new()
        .route("/v1/self/decisions", get(list_decisions))
        .route(
            "/v1/self/decisions/{decision_id}/answer",
            post(answer_decision),
        )
        .route(
            "/v1/communities",
            get(list_communities).post(create_community),
        )
        .route(
            "/v1/communities/{community_id}",
            get(read_community).delete(dissolve_community),
        )
        .route("/v1/communities/{community_id}/members", post(add_member))
        .route(
            "/v1/communities/{community_id}/invites",
            get(list_invites).post(invite),
        )
        .route(
            "/v1/communities/{community_id}/invites/{proposal_id}",
            delete(withdraw_invite),
        )
        .route(
            "/v1/communities/{community_id}/members/{key_id}",
            delete(remove_member),
        )
        .route(
            "/v1/communities/{community_id}/members/{key_id}/role",
            post(change_role),
        )
        .route(
            "/v1/communities/{community_id}/leave",
            post(leave_community),
        )
        .route(
            "/v1/communities/{community_id}/changes/envelope",
            post(change_envelope),
        )
        .route(
            "/v1/communities/{community_id}/changes/cosign",
            post(change_cosign),
        )
        .route(
            "/v1/communities/{community_id}/changes/assemble",
            post(change_assemble),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocols_parse_only_what_can_be_evaluated() {
        assert_eq!(Protocol::parse("founder_only"), Some(Protocol::FounderOnly));
        assert_eq!(Protocol::parse("unanimous"), Some(Protocol::Unanimous));
        assert_eq!(Protocol::parse("majority"), Some(Protocol::Majority));
        assert_eq!(
            Protocol::parse("quorum:2/3"),
            Some(Protocol::Quorum { m: 2, n: 3 })
        );
        // Split-brain and nonsense shapes are refused.
        for bad in [
            "quorum:1/2",
            "quorum:0/1",
            "quorum:4/3",
            "weighted:x",
            "custom:y",
            "",
        ] {
            assert_eq!(Protocol::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn member_and_no_role_are_one_fact() {
        assert_eq!(normalize_role(Some("member")), None);
        assert_eq!(normalize_role(Some(" ")), None);
        assert_eq!(normalize_role(None), None);
        assert_eq!(normalize_role(Some("founder")).as_deref(), Some("founder"));
    }

    #[test]
    fn the_op_round_trips_through_the_envelope_member() {
        let op = ChangeOp::Add {
            key_id: "k".into(),
            role: None,
        };
        let v = serde_json::to_value(&op).unwrap();
        assert_eq!(v, serde_json::json!({"op": "add", "key_id": "k"}));
        assert_eq!(serde_json::from_value::<ChangeOp>(v).unwrap(), op);
        assert_eq!(
            serde_json::to_value(ChangeOp::Dissolve).unwrap(),
            serde_json::json!({"op": "dissolve"})
        );
    }
}
