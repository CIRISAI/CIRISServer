//! **Blocking a person** (CIRISServer#1023, #1035 step 1): `PUT
//! /v1/federation/peers/{key_id}/trust` with `{"trust": "blocked"}`, the
//! route and body the app already sends from the peer card
//! (`setFederationPeerTrust`).
//!
//! Until 0.7.7 this saved a label and nothing more, while the app said all
//! traffic would be refused. A block is now two acts, as the Constitution, Persist
//! and Edge sessions answered on #1035 (2026-12-19):
//!
//! 1. **The refusal** (CC 3.4, "A node's refusal of a peer"): one
//!    `config:refused_peer` row about this node naming the peer, made by
//!    persist's producer (`ask::moderation::refuse_peer`). While it stands the
//!    node takes nothing new from the peer, a device of theirs or a node they
//!    own, except every row of a room both are in and the rows it needs to
//!    read what it holds. The refusing is persist's admission door (63.3) and
//!    edge's store (47.6.0, "rows signed by a peer this node refuses are
//!    refused by the store"). The server adds no check of its own.
//! 2. **Leaving the rooms of two**: the person leaves every room of exactly
//!    two they share with the peer, through the room's own leave. Once left it
//!    is no longer a room both are in, so the refusal covers its messages,
//!    rings and a re-founding. Larger shared rooms are not left; hiding the
//!    peer's posts there is the client's.
//!
//! **Asked for, never assumed.** The apps released up to 0.7.2 tell the person
//! that a block "only marks the person on this device". So a plain request
//! (`{"trust": "blocked"}`) saves the #261 label only, as in 0.7.6, and the two
//! acts above run when the request asks for them (`"refuse": true`). An app
//! that reads the word `peer:block` in `features` asks for them.
//!
//! Any other trust word, while a refusal of the peer stands, is the unblock:
//! every standing refusal row of the peer is withdrawn (CC 3.4: "lifted by its
//! withdrawal and by nothing else"). It rejoins no room; a new invitation is
//! needed. An address already shown is not taken back (CC 5.4.6). The other
//! words stay the #261 label ([`crate::federation_peers`]).
//!
//! **Who signs.** CC 3.4: "The node or its live owner signs it", and the node,
//! as the row's subject, may withdraw a refusal whoever signed it. The person
//! signs, about each of their devices ([`crate::block_everywhere`], #1112); where
//! that can't be written the node signs its own row. The leave is the person's
//! act too, with the pen opened for this request; a delegate may do neither
//! (`CapabilityVerb::ChatAuthor`, never delegatable).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use serde::Deserialize;

use ciris_persist::ask::claims::{refusals_in_force, refused_list};
use ciris_persist::ask::moderation::{refuse_peer, RefusedPeer};
use ciris_persist::ask::produce::claim_withdraw;
use ciris_persist::federation::edition2::names::RowId;
#[allow(unused_imports)]
use ciris_persist::federation::FederationDirectory as _;

use crate::auth::gate::CapabilityVerb;
use crate::auth::refusal::refuse;
use crate::contacts_chat::{require_owner, require_verb, ChatState, Owner};
use crate::gone::persist::prelude::Engine;
use crate::rooms::{RoomView, Writer};

/// The word in `features` of `GET /v1/federation/conformance` that says this
/// node serves a block that refuses (CIRISServer#1023). An app reads it, never
/// a version (CIRISClient#512): with the word it says what a block stops and
/// sends `"refuse": true`.
///
/// Named since 0.7.9, with nothing left in [`NOT_YET`].
/// `tests::the_word_is_named_only_with_no_gap_open` holds the two together.
pub const FEATURE: &str = "peer:block";

/// Whether a plain `{"trust": "blocked"}` refuses the peer and leaves the
/// rooms of two. It stays `false` with [`FEATURE`] named: the apps released up
/// to 0.7.2 know no feature word, send the plain request, and tell the person
/// that a block "doesn't stop their messages or calls yet". A chat that is
/// left cannot be rejoined without a new invitation, so nothing of that
/// happens on a request that did not ask for it.
pub const BLOCK_REFUSES_BY_DEFAULT: bool = false;

/// What still reaches this node from a blocked person, each with why, stated
/// in every block answer (`block.not_yet`, `[{what, why}]`) so a caller is not
/// told more than happens. Empty since Persist 63.4.0, which closed the last
/// two (0.7.7 ships it, and the list was only emptied in 0.7.9):
///
/// - the contact request: CC 3.4 (rc24), "A row addressed to the node's person
///   as a request is none of the three, whatever its family, and it is not
///   taken" (`ask::refusal_door`);
/// - the direct link: CC 5.4.6, "A yes also ends when its giver's node refuses
///   the peer" (`ask::reads::may_show_address`).
///
/// A new invitation is stopped by the server's own gate ([`gate_claims`]), by
/// the person it names. What no gate here can know: an invitation of a blocked
/// person that names nobody, or somebody else, under a room key nobody has
/// seen (Persist, 2026-12-24). It is listed as unproven (`inviter_person` is
/// `null`), and nothing in it says it is theirs.
/// Name a gap here again if one is found, and the word goes with it.
pub const NOT_YET: &[(&str, &str)] = &[];

/// Sealed invitations not held because they claim a refused peer (CC 3.4),
/// since this process started.
static INVITATIONS_REFUSED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// How many sealed invitations this process did not hold because they claim a
/// refused peer.
#[must_use]
pub fn invitations_refused() -> u64 {
    INVITATIONS_REFUSED.load(std::sync::atomic::Ordering::Relaxed)
}

/// Count one invitation not held (the gate's arrival arm).
pub(crate) fn count_invitation_refused() {
    INVITATIONS_REFUSED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

/// What the gate answers for the persons and keys a sealed invitation claims
/// as its inviter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ClaimGate {
    /// No refusal in force names any claim: take the invitation, answer it.
    Take,
    /// A refusal in force names the claim's person (`peer`, the refused
    /// identity reference persist names): hold nothing, return no room key.
    Refused { peer: String },
    /// Not known yet: the rows persist's reading waits on. Return no room key
    /// yet; the person presses again.
    Waiting(Vec<String>),
    /// The reading failed otherwise: fail closed for an answer.
    Unreadable(String),
}

/// **THE ROOM-KEY GATE** (CC 3.4 rc24, CIRISServer#1023): "A room key is the
/// peer's where a binding the node holds names the peer as its person, or a
/// sealed invitation the node opened claims so. A node returns no room key to
/// a sealed invitation that claims a refused peer." And: "A claim is enough
/// to refuse, proven or not."
///
/// `claims` are what the invitation claims about its inviter (its person,
/// the person of a chat of two, the inviting voice, the node its in-room
/// binding names). Each is asked of persist's `refused_at` with THIS node as
/// `node` (the id persist's own door uses as "me": the node engine's
/// identity reference, [`crate::graph_config::node_pen`]). Refused wins; a wait
/// is a wait; no claim at all is a take ("while no binding or claim is held
/// the answer is take").
pub(crate) async fn gate_claims(engine: &Arc<Engine>, claims: &[String]) -> ClaimGate {
    use ciris_persist::ask::claims::{refused_at, RefusedAt};
    let claims: BTreeSet<&str> = claims.iter().map(String::as_str).filter(|c| !c.is_empty()).collect();
    if claims.is_empty() {
        return ClaimGate::Take;
    }
    let node = match node_of(engine).await {
        Ok((_, pen)) => pen.iss,
        Err(e) => return ClaimGate::Unreadable(format!("this node's key: {e}")),
    };
    let dir = engine.federation_directory();
    let mut waits: Vec<String> = Vec::new();
    for c in claims {
        match refused_at(dir.as_ref(), &node, c).await {
            Ok(RefusedAt::No) => {}
            Ok(RefusedAt::Refused { peer, .. }) => return ClaimGate::Refused { peer },
            Ok(RefusedAt::Waiting(rows)) => waits.extend(rows.iter().map(RowId::hex)),
            Err(ciris_persist::ask::seats::AskError::Waiting { lacks, .. }) => {
                waits.extend(lacks.iter().map(RowId::hex));
            }
            Err(e) => return ClaimGate::Unreadable(format!("refused_at: {e}")),
        }
    }
    if waits.is_empty() {
        ClaimGate::Take
    } else {
        waits.sort();
        waits.dedup();
        ClaimGate::Waiting(waits)
    }
}

/// The routes a person is offered when an accept is refused because the
/// inviter is refused: decline the invitation, or unblock the person.
pub(crate) fn refused_accept_routes(room: &str, peer: &str) -> serde_json::Value {
    serde_json::json!({
        "decline": { "method": "POST", "path": format!("/v1/self/invites/{room}/decline") },
        "unblock": {
            "method": "PUT",
            "path": format!("/v1/federation/peers/{peer}/trust"),
            "body": { "trust": "trusted" },
        },
    })
}

/// **The accept route's gate** (`POST /v1/self/invites/{id}/accept`): `None`
/// to go on; otherwise the refusal, with the routes the person has. Refused:
/// 409 `block.inviter_refused`, naming the decline route and the unblock
/// route; the invitation stays held. Waiting: 409 `block.refusal_undecided`
/// and what it waits on (no retry here: the person presses again).
/// Unreadable: 503 `block.refusal_unreadable`. An invitation not held is
/// left to the route's own 404.
pub(crate) async fn accept_gate(st: &ChatState, room: &str) -> Option<Response> {
    let inv = st.rooms.invitations().await.ok()?.into_iter().find(|i| i.room == room)?;
    let claims = st.rooms.invitation_claims(&inv).await;
    match gate_claims(&st.engine, &claims).await {
        ClaimGate::Take => None,
        ClaimGate::Refused { peer } => Some(
            (
                StatusCode::CONFLICT,
                Json(serde_json::json!({
                    "error": "You blocked the person who sent this invitation. Unblock them to accept it, or decline it.",
                    "reason_id": "block.inviter_refused",
                    "proposal_id": room,
                    "routes": refused_accept_routes(room, &peer),
                })),
            )
                .into_response(),
        ),
        ClaimGate::Waiting(rows) => Some(
            (
                StatusCode::CONFLICT,
                Json(serde_json::json!({
                    "error": "This device can't tell yet whether you blocked the person who sent this. Try again shortly.",
                    "reason_id": "block.refusal_undecided",
                    "proposal_id": room,
                    "waits_on": rows,
                })),
            )
                .into_response(),
        ),
        ClaimGate::Unreadable(e) => Some(refuse(StatusCode::SERVICE_UNAVAILABLE, "block.refusal_unreadable", e)),
    }
}

/// [`NOT_YET`] as the answer states it.
fn not_yet_json() -> serde_json::Value {
    NOT_YET
        .iter()
        .map(|(what, why)| serde_json::json!({ "what": what, "why": why }))
        .collect()
}

/// What a block refuses today: every row the person, a device of theirs or a
/// node they own signs, outside a room both are in (persist's admission door,
/// CC 3.4); and the rooms of two, which the blocker leaves.
const REFUSES: &[&str] = &["rows_they_sign_outside_a_shared_room", "rooms_of_two_left"];

/// The trust word that blocks.
const BLOCKED: &str = "blocked";

/// Body for `PUT /v1/federation/peers/{key_id}/trust` — the agent's
/// `FederationPeerTrustUpdateRequest` (`extra="forbid"` ⇒ `deny_unknown_fields`).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustUpdateRequest {
    trust: String,
    /// With `blocked`: `true` refuses the peer and leaves the rooms of two;
    /// `false` saves the label only. Absent: [`BLOCK_REFUSES_BY_DEFAULT`].
    #[serde(default)]
    refuse: Option<bool>,
}

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0)
}

/// This node's refusals in force, per peer (persist `refused_list`: the
/// `config:refused_peer` rows that stand, and a legacy `refused_peers` set's
/// peers). Read for the peer list and card: a store that cannot answer reads
/// as none, and is logged.
pub(crate) async fn refused_here(engine: &Arc<Engine>) -> BTreeSet<String> {
    let node = match node_of(engine).await {
        Ok((_, pen)) => pen.iss,
        Err(e) => {
            tracing::warn!(error = %e, "peer block: this node's key is not readable; no refusal is shown");
            return BTreeSet::new();
        }
    };
    match refused_list(engine.federation_directory().as_ref(), &node).await {
        Ok(m) => m.into_keys().collect(),
        Err(e) => {
            tracing::warn!(error = %e, "peer block: the refusals in force do not read; none is shown");
            BTreeSet::new()
        }
    }
}

/// The engine that signs as this node and its pen (the config plane's,
/// [`crate::graph_config::node_pen`]: a refusal is a `config:` row about
/// the node).
async fn node_of(engine: &Arc<Engine>) -> anyhow::Result<(Engine, ciris_persist::ask::produce::Pen)> {
    let signing = crate::graph_config::plane_engine(engine)?;
    let pen = crate::graph_config::node_pen(&signing).await?;
    Ok((signing, pen))
}

/// The refusal rows of `peer` that stand on this node (persist
/// `refusals_in_force`), with the node's signing engine and pen.
async fn standing_of(
    engine: &Arc<Engine>,
    peer: &str,
) -> Result<(Engine, ciris_persist::ask::produce::Pen, Vec<RowId>), Response> {
    let (signing, pen) = node_of(engine).await.map_err(|e| unavailable(format!("this node's key: {e}")))?;
    let refusals = refusals_in_force(engine.federation_directory().as_ref(), &pen.iss)
        .await
        .map_err(|e| unavailable(format!("refusals_in_force: {e}")))?;
    let rows = refusals.standing.get(peer).cloned().unwrap_or_default();
    Ok((signing, pen, rows))
}

fn unavailable(detail: String) -> Response {
    refuse(StatusCode::SERVICE_UNAVAILABLE, "peer.block_store_unavailable", detail)
}

/// Sign `draft` as the node and put it through the door, as a config write
/// does ([`crate::graph_config::set_config`]). Answers the row id.
async fn sign_put(
    engine: &Arc<Engine>,
    signing: &Engine,
    draft: &ciris_persist::federation::edition2::emit::Draft,
    what: &str,
) -> Result<RowId, Response> {
    let statement = signing
        .sign_draft(draft)
        .await
        .map_err(|e| unavailable(format!("sign the {what}: {e}")))?;
    engine
        .put_edition2_statement(&statement, None)
        .await
        .map_err(|e| unavailable(format!("put the {what}: {e}")))?;
    crate::graph_config::invalidate_engine(engine);
    crate::mesh_runtime::wake_store().await;
    RowId::of_statement(&statement).ok_or_else(|| unavailable(format!("the {what} names no row")))
}

/// **Refuse `peer`**: one `config:refused_peer` row, unless one already
/// stands (a second block writes nothing: two rows naming one peer would both
/// stand and each need its own withdrawal). Answers the standing rows and
/// whether they were there before.
async fn refuse_peer_here(engine: &Arc<Engine>, peer: &str) -> Result<(Vec<RowId>, bool), Response> {
    let (signing, pen, standing) = standing_of(engine, peer).await?;
    if !standing.is_empty() {
        return Ok((standing, true));
    }
    let draft = refuse_peer(
        &pen,
        &RefusedPeer {
            node: &pen.iss,
            peer,
            // The node's own row exercises no standing and names no head
            // (CC 3.4, "A node's configuration leaf is one slot").
            head: None,
            asserted_at_ms: now_ms(),
        },
    )
    .map_err(|e| refuse(StatusCode::BAD_REQUEST, "peer.block_malformed", format!("refuse_peer: {e}")))?;
    let row = sign_put(engine, &signing, &draft, "refusal").await?;
    tracing::info!(peer = %peer, row = %row.hex(), "peer block: this node refuses the peer (CC 3.4)");
    Ok((vec![row], false))
}

/// **Lift every refusal of `peer`**: a withdrawal by the node of each
/// standing row. The node may withdraw its own row and, as the row's subject,
/// its owner's (CC 3.4). Answers the rows withdrawn.
async fn withdraw_refusals(engine: &Arc<Engine>, peer: &str) -> Result<Vec<RowId>, Response> {
    let (signing, pen, standing) = standing_of(engine, peer).await?;
    let dir = engine.federation_directory();
    let mut out = Vec::with_capacity(standing.len());
    for id in standing {
        let statement = dir
            .edition2_voices(&id)
            .await
            .map_err(|e| unavailable(format!("the refusal {}: {e}", id.hex())))?
            .into_iter()
            .next()
            .ok_or_else(|| unavailable(format!("the refusal {} is not held whole", id.hex())))?;
        // `head` None: the signer's or the subject's own withdrawal.
        let draft = claim_withdraw(&pen, &statement, None, now_ms())
            .map_err(|e| unavailable(format!("claim_withdraw {}: {e}", id.hex())))?;
        sign_put(engine, &signing, &draft, "withdrawal").await?;
        tracing::info!(peer = %peer, row = %id.hex(), "peer block: a refusal of the peer is withdrawn");
        out.push(id);
    }
    Ok(out)
}

/// This device refuses `peer` as the person's other devices do, by a row the node
/// signs ([`crate::block_everywhere`]). Answers the row.
pub(crate) async fn copy_here(engine: &Arc<Engine>, peer: &str) -> Result<RowId, String> {
    let (rows, _) = refuse_peer_here(engine, peer).await.map_err(|r| format!("refused with {}", r.status()))?;
    rows.first().copied().ok_or_else(|| "no row was written".to_owned())
}

/// What stands against `peer` on this device ends, signed by the node.
pub(crate) async fn lift_here(engine: &Arc<Engine>, peer: &str) -> Result<(), String> {
    withdraw_refusals(engine, peer).await.map(drop).map_err(|r| format!("refused with {}", r.status()))
}

/// Whether `room` is a room of exactly two that the owner shares with
/// `peer`: the two-person chat this node keeps with them, or a room whose
/// roster is two keys, the other one the peer's (a public room's roster
/// names the person; a private room's names a room key, read through the
/// binding this node opened for it).
async fn shared_room_of_two(
    st: &ChatState,
    owner: &Owner,
    room: &RoomView,
    peer: &str,
    peer_nodes: &BTreeSet<String>,
) -> bool {
    if st.rooms.pair_with(&room.group).await.as_deref() == Some(peer) {
        return true;
    }
    if room.roster.len() != 2 {
        return false;
    }
    let me = st.rooms.speaker(room, &owner.key_id).await.ok().flatten();
    let Some(other) = room.roster.iter().find(|k| Some(k.as_str()) != me.as_deref()) else {
        return false;
    };
    if other == peer {
        return true;
    }
    match st.rooms.node_of_room_key(&room.group, other).await {
        Some(node) => peer_nodes.contains(&node),
        None => false,
    }
}

/// **Leave every room of exactly two shared with `peer`** (the second act of
/// a block), through the room's own leave ([`crate::rooms::RoomsHost::leave`]).
/// Answers the rooms left and, for each one not left, why.
async fn leave_rooms_of_two(
    st: &ChatState,
    owner: &Owner,
    pen: &Writer,
    peer: &str,
    peer_nodes: &BTreeSet<String>,
) -> (Vec<String>, Vec<serde_json::Value>) {
    let rooms = match st.rooms.rooms_of(&owner.key_id).await {
        Ok(r) => r,
        Err(r) => {
            return (
                Vec::new(),
                vec![serde_json::json!({ "community_id": null, "reason_id": r.reason, "detail": r.detail })],
            )
        }
    };
    let (mut left, mut not_left) = (Vec::new(), Vec::new());
    for room in rooms {
        if !shared_room_of_two(st, owner, &room, peer, peer_nodes).await {
            continue;
        }
        match st.rooms.leave(&room, pen).await {
            Ok(_) => {
                tracing::info!(room = %room.group, peer = %peer, "peer block: left the room of two");
                left.push(room.group);
            }
            Err(r) => {
                tracing::warn!(room = %room.group, reason = r.reason, detail = %r.detail, "peer block: the room of two was not left");
                not_left.push(serde_json::json!({
                    "community_id": room.group,
                    "reason_id": r.reason,
                    "detail": r.detail,
                }));
            }
        }
    }
    (left, not_left)
}

/// **The larger rooms the owner still shares with `peer`** (0.7.9,
/// CIRISClient#736): a block does not leave them, and hiding what the peer
/// writes there is the app's, which has to know which rooms they are. In a
/// private room a member is told by the binding this node opened for their
/// room key: a member whose binding it does not hold is not known, so a room
/// can be missing here and is never named wrongly.
async fn larger_rooms_shared(
    st: &ChatState,
    owner: &Owner,
    peer: &str,
    peer_nodes: &BTreeSet<String>,
) -> Vec<String> {
    let mut out = Vec::new();
    for room in st.rooms.rooms_of(&owner.key_id).await.unwrap_or_default() {
        if room.roster.len() < 3 {
            continue;
        }
        let mut there = st.rooms.person_in_room(&room, peer).await;
        if !there && room.private {
            for key in &room.roster {
                if st.rooms.node_of_room_key(&room.group, key).await.is_some_and(|n| peer_nodes.contains(&n)) {
                    there = true;
                    break;
                }
            }
        }
        if there {
            out.push(room.group);
        }
    }
    out
}

/// The peer and what they own, nodes and agents (an owner reading that fails
/// reads none).
async fn peer_nodes_of(st: &ChatState, peer: &str) -> BTreeSet<String> {
    let dir = st.engine.federation_directory();
    let mut nodes: BTreeSet<String> = crate::auth::ownership::keys_owned_by(dir.as_ref(), peer)
        .await
        .unwrap_or_default()
        .into_iter()
        .collect();
    nodes.insert(peer.to_owned());
    nodes
}

/// **The invitations this node already holds from the peer** (the
/// Constitution session's answer on #1035, 2026-12-22): a refusal takes
/// nothing new and drops nothing held (CC 3.4: it "changes no count" and is
/// "never a verdict on the peer"), and a decline is the person's own signed
/// act. So the block answer lists them, each with the decline the app may
/// offer (`POST /v1/self/invites/{proposal_id}/decline`,
/// [`crate::membership_invites`]), and declines nothing itself.
///
/// An invitation is the peer's when what it claims about its inviter
/// ([`crate::rooms::RoomsHost::invitation_claims`]: the person it names, the
/// person of a chat of two, the inviting voice, the node its in-room binding
/// names) is the peer or a node of theirs. The claim was read when the
/// invitation arrived (CC 3.4 rc24: "a sealed invitation the node opened
/// claims so"); an invitation held from before 0.7.7 is read from its stored
/// fields.
async fn held_invitations_from(st: &ChatState, peer: &str, peer_nodes: &BTreeSet<String>) -> Vec<serde_json::Value> {
    let held = match st.rooms.invitations().await {
        Ok(h) => h,
        Err(r) => {
            tracing::warn!(reason = r.reason, detail = %r.detail, "peer block: the held invitations do not read");
            return Vec::new();
        }
    };
    let mut out = Vec::new();
    for i in held {
        let from_peer = st
            .rooms
            .invitation_claims(&i)
            .await
            .iter()
            .any(|c| c == peer || peer_nodes.contains(c));
        if !from_peer {
            continue;
        }
        out.push(serde_json::json!({
            "proposal_id": i.room,
            "group_id": i.room,
            "group_name": i.name,
            "is_pair_room": i.pair_with.is_some(),
            "decline": {
                "method": "POST",
                "path": format!("/v1/self/invites/{}/decline", i.room),
            },
        }));
    }
    out
}

fn hexes(rows: &[RowId]) -> Vec<String> {
    rows.iter().map(RowId::hex).collect()
}

/// `PUT /v1/federation/peers/{key_id}/trust` (OWNER) → `{ "data":
/// LocalPeerState, "block": {…} }`. `blocked` refuses the peer and leaves
/// the rooms of two; any other word lifts a standing refusal and keeps the
/// word as the #261 label. 404 `PEER_NOT_FOUND` for a key not in the
/// directory, as before.
async fn set_trust(
    State(st): State<ChatState>,
    Path(key_id): Path<String>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let owner = match require_owner(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let req: TrustUpdateRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return refuse(StatusCode::BAD_REQUEST, "peer.trust_malformed", format!("expected {{\"trust\": \"…\"}}: {e}")),
    };
    if !crate::federation_peers::TRUST_VOCAB.contains(&req.trust.as_str()) {
        return refuse(
            StatusCode::BAD_REQUEST,
            "peer.trust_malformed",
            format!(
                "trust must be one of {}: got {:?}",
                crate::federation_peers::TRUST_VOCAB.join("|"),
                req.trust
            ),
        );
    }
    let key_id = key_id.trim().to_owned();
    let rec = match st.engine.federation_directory().lookup_public_key(&key_id).await {
        Ok(Some(rec)) => rec,
        Ok(None) => return crate::federation_peers::peer_not_found(&key_id),
        Err(e) => return unavailable(format!("store: {e}")),
    };
    if req.trust == BLOCKED && req.refuse.unwrap_or(BLOCK_REFUSES_BY_DEFAULT) {
        block(&st, &headers, &owner, rec, &key_id).await
    } else {
        unblock_and_label(&st, &headers, &owner, rec, &key_id, &req.trust).await
    }
}

async fn block(
    st: &ChatState,
    headers: &HeaderMap,
    owner: &Owner,
    rec: crate::gone::persist::federation::types::KeyRecord,
    peer: &str,
) -> Response {
    if let Some(r) = require_verb(owner, CapabilityVerb::ChatAuthor, "peer.block_delegation_denied") {
        return r;
    }
    if peer == owner.key_id || peer == owner.node_key_id {
        return refuse(StatusCode::BAD_REQUEST, "peer.block_self", "You can't block yourself.");
    }
    // The person's pen first: a block that could not leave its rooms of two
    // is not written at all.
    let pen = match crate::communities::chat_pen_of(st, headers, owner).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let already = match standing_of(&st.engine, peer).await {
        Ok((_, _, rows)) => !rows.is_empty(),
        Err(r) => return r,
    };
    // On all of the person's devices. Where not even this one could be told that
    // way, its node refuses by itself, and the pass over the devices goes on with it.
    let told = crate::block_everywhere::press(&st.engine, &st.rooms, &pen, peer).await.unwrap_or_else(|e| {
        tracing::warn!(error = %e, "peer block: held on this device first; the others follow");
        crate::block_everywhere::Told::default()
    });
    let (rows, _) = match refuse_peer_here(&st.engine, peer).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    // Nothing more is sent to a person who is blocked (0.7.7).
    let _ = crate::connect_requests::stop(&st.rooms, &owner.key_id, peer, crate::connect_requests::reason::BLOCKED).await;
    let peer_nodes = peer_nodes_of(st, peer).await;
    let (left, not_left) = leave_rooms_of_two(st, owner, &pen, peer, &peer_nodes).await;
    let still_together = larger_rooms_shared(st, owner, peer, &peer_nodes).await;
    let held = held_invitations_from(st, peer, &peer_nodes).await;
    let data = crate::federation_peers::peer_state(&st.engine, rec, true).await;
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "data": data,
            "block": {
                "refused": true,
                "refusal_rows": hexes(&rows),
                "already_refused": already,
                // How many of the person's devices it is written for, this one among them.
                "devices": told.devices,
                "devices_not_yet": told.not_written,
                "left_rooms": left,
                "rooms_not_left": not_left,
                "still_together": still_together,
                "refuses": REFUSES,
                "not_yet": not_yet_json(),
                "held_invitations": held,
            },
        })),
    )
        .into_response()
}

async fn unblock_and_label(
    st: &ChatState,
    headers: &HeaderMap,
    owner: &Owner,
    rec: crate::gone::persist::federation::types::KeyRecord,
    peer: &str,
    trust: &str,
) -> Response {
    let standing = match standing_of(&st.engine, peer).await {
        Ok((_, _, rows)) => rows,
        Err(r) => return r,
    };
    let mut withdrawn: Vec<RowId> = Vec::new();
    // Any word but `blocked` lifts a standing refusal, whatever the body says;
    // a plain `blocked` (the label) leaves it standing.
    if trust != BLOCKED {
        let denied = require_verb(owner, CapabilityVerb::ChatAuthor, "peer.block_delegation_denied");
        if let (Some(r), false) = (denied, standing.is_empty()) {
            return r;
        }
        // On all of the person's devices, also where only another one holds it yet.
        if owner.caller.actor.is_none() {
            if let Ok(pen) = crate::communities::chat_pen_of(st, headers, owner).await {
                match crate::block_everywhere::lift(&st.engine, &st.rooms, &pen, peer).await {
                    Ok(w) => withdrawn = w,
                    Err(e) => tracing::warn!(error = %e, "peer block: lifted on this device first; the others follow"),
                }
            }
        }
        withdrawn.extend(match withdraw_refusals(&st.engine, peer).await {
            Ok(w) => w,
            Err(r) => return r,
        });
    }
    let label_kept =
        match crate::federation_peers::write_trust_label(&st.engine, peer, trust, &owner.caller.wa_id).await {
            Ok(k) => k,
            Err(r) => return r,
        };
    if trust == BLOCKED {
        // The label alone refuses nothing, but whoever sets it does not want
        // their own request to that person to go on (0.7.7).
        let _ = crate::connect_requests::stop(&st.rooms, &owner.key_id, peer, crate::connect_requests::reason::BLOCKED).await;
    }
    // A legacy `refused_peers` set may still name the peer: it is read, never
    // written, and ends only with its `config:admission` row (CC 3.4).
    let refused = refused_here(&st.engine).await.contains(peer);
    let data = crate::federation_peers::peer_state(&st.engine, rec, refused).await;
    let mut block: BTreeMap<&str, serde_json::Value> = BTreeMap::new();
    block.insert("refused", serde_json::json!(refused));
    block.insert("withdrawn_rows", serde_json::json!(hexes(&withdrawn)));
    block.insert("label_kept", serde_json::json!(label_kept));
    (StatusCode::OK, Json(serde_json::json!({ "data": data, "block": block }))).into_response()
}

/// `GET /v1/self/blocked` (0.7.9, asked by the Client): **whom this device
/// refuses**, newest first: `{ "blocked": [{ key_id, display_name, since,
/// refusal_rows }], "total" }`. A person is in no other list
/// (`GET /v1/federation/peers` holds devices and services). Refusals in force
/// only; a plain label is none. A store that can't answer is a 503, never an
/// empty list: "nobody is blocked" would be a wrong comfort.
async fn blocked(State(st): State<ChatState>, headers: HeaderMap) -> Response {
    let owner = match require_owner(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    if let Some(r) = require_verb(&owner, CapabilityVerb::ChatRead, "peer.block_delegation_denied") {
        return r;
    }
    let node = match node_of(&st.engine).await {
        Ok((_, pen)) => pen.iss,
        Err(e) => return unavailable(format!("this node's key: {e}")),
    };
    let dir = st.engine.federation_directory();
    let held = match refused_list(dir.as_ref(), &node).await {
        Ok(m) => m,
        Err(e) => return unavailable(format!("the refusals in force: {e}")),
    };
    st.rooms.names_ready().await;
    let mut out: Vec<(u64, serde_json::Value)> = Vec::with_capacity(held.len());
    for (peer, rows) in held {
        // When it began: the oldest refusal that stands. 0: its row says none
        // here (a legacy `refused_peers` set names no instant for one peer).
        let mut since = 0u64;
        for row in &rows {
            if let Ok(ciris_persist::ask::rows::Loaded::Row(r)) = ciris_persist::ask::rows::load_row(dir.as_ref(), row).await {
                let at = r.payload.as_ref().and_then(|p| p.get_text("asserted_at")).and_then(|v| v.as_u64()).unwrap_or(0);
                since = if since == 0 { at } else { since.min(at) };
            }
        }
        let at = i64::try_from(since).ok().filter(|n| *n > 0).and_then(chrono::DateTime::from_timestamp_millis);
        out.push((
            since,
            serde_json::json!({
                "key_id": peer,
                "display_name": st.rooms.display_name(&owner.key_id, &peer),
                "since": at.map(|t| t.to_rfc3339()),
                "refusal_rows": hexes(&rows),
            }),
        ));
    }
    out.sort_by(|a, b| b.0.cmp(&a.0));
    let list: Vec<serde_json::Value> = out.into_iter().map(|(_, v)| v).collect();
    Json(serde_json::json!({ "blocked": list, "total": list.len() })).into_response()
}

/// The block routes, on the chat state (a block leaves rooms with the
/// person's pen).
pub(crate) fn routes() -> Router<ChatState> {
    Router::new()
        .route("/v1/federation/peers/{key_id}/trust", axum::routing::put(set_trust))
        .route("/v1/self/blocked", axum::routing::get(blocked))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The word the app reads (CIRISClient#512). A rename is a wire break: the
    /// app would hide a block that works.
    #[test]
    fn the_feature_word_is_the_one_the_app_reads() {
        assert_eq!(FEATURE, "peer:block");
    }

    /// The word is named, and a plain block still does no more than the
    /// released apps say.
    #[test]
    fn a_plain_block_stays_a_label_with_the_word_named() {
        assert!(include_str!("conformance.rs").contains("peer_block::FEATURE"), "the word is not named");
        assert!(!BLOCK_REFUSES_BY_DEFAULT, "an app that knows no feature word would leave a chat unasked");
    }

    /// A plain block is the label; `refuse` asks for the two acts.
    #[test]
    fn a_plain_block_does_not_ask_for_the_refusal() {
        let plain: TrustUpdateRequest = serde_json::from_str(r#"{"trust":"blocked"}"#).expect("parse");
        assert!(!plain.refuse.unwrap_or(BLOCK_REFUSES_BY_DEFAULT));
        let asked: TrustUpdateRequest = serde_json::from_str(r#"{"trust":"blocked","refuse":true}"#).expect("parse");
        assert_eq!(asked.refuse, Some(true));
    }

    /// **`peer:block` is named only while nothing of a blocked person's gets
    /// through** (CIRISServer#1023): with the word, the app says that a block
    /// stops them.
    #[test]
    fn the_word_is_named_only_with_no_gap_open() {
        let named = include_str!("conformance.rs").contains("peer_block::FEATURE");
        assert_eq!(named, NOT_YET.is_empty(), "the word and the open gaps disagree: {NOT_YET:?}");
    }

    /// The body is the agent's shape, strictly.
    #[test]
    fn the_body_is_one_trust_word() {
        let ok: TrustUpdateRequest = serde_json::from_str(r#"{"trust":"blocked"}"#).expect("parse");
        assert_eq!(ok.trust, BLOCKED);
        assert!(serde_json::from_str::<TrustUpdateRequest>(r#"{"trust":"blocked","why":"x"}"#).is_err());
    }
}
