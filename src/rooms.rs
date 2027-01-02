//! 0.6 rev 6: rooms and chat on persist's producers and edge's room keys.
//!
//! Ownership (the project lead's ruling): persist owns every row shape (the
//! drafts of `ciris_persist::ask::produce`), edge owns the room crypto
//! (`ciris_edge::rooms::keys::Rooms`, the sealed mailbox), the server signs
//! and wires. Nothing here builds a row by hand: a body map is the server's
//! and the client's (Constitution 2026-11-29), everything around it is
//! persist's.
//!
//! # Who is in a room
//!
//! People join rooms, not nodes. In a PUBLIC room the roster names the
//! person (their identity reference) and the person's key signs. In a
//! PRIVATE room the roster names a ROOM KEY (a voice, CC 2.6.1.11): a fresh
//! composite key minted on this node for (person, room), with its own
//! `key:record` carrying `room`, `kem_xwing_pubkey` and the seat commitment
//! (`SHA-256(CDE(["CEG-seat/2", room, room_key, person, nonce]))`). Every
//! private-room row is signed by that key and names its voice head (the
//! key's own record, a voice of one key) under `refs.also.voice`. The node
//! key never signs a room row and is never a leaf.
//!
//! # Keys (no MLS on day one)
//!
//! The MINTER of an epoch key is the writing voice itself, with its own epoch
//! count (edge's `Rooms::mint` / `next_epoch` under the voice's identity
//! reference). Before its first sealed write a voice mints and grants to every
//! key of the wrap set (persist `seats::wrap_set`), one `key_grant:epoch:v1`
//! row per recipient (persist `produce::key_grant`, `GrantAt::PrivateRoom`
//! with the roster head), carrying edge's `xwing_hpke_aes256_gcm_hkdf_sha256`
//! wrap to the recipient room key's `kem_xwing_pubkey`. On an admission the
//! voice grants its CURRENT key to the joiner (no new epoch). After a removal
//! or a resignation every key held for the room is closed for sealing
//! (`Rooms::require_fresh_epoch`) and the next write mints a new epoch, which
//! the departed key is not granted.
//!
//! # Invitations
//!
//! "The envelope is transport; the acceptance is a row" (Constitution, rev
//! 6b; CC 3.1.3.2, 2.6.1.4, 4.4.3.9, 4.5.13). The invitation and its answer
//! travel as SEALED ENVELOPES (edge's mailbox, `SealedScope::Stranger`): the
//! invitation to the invitee's identity thumbprint, sealed (`Rooms::seal_to`,
//! info `CEG-invitation/2`) to the invitee's room-binding X-Wing key; the
//! answer to the inviting voice's thumbprint, sealed to its
//! `kem_xwing_pubkey`. What they carry are ROWS:
//!
//! - the invitation carries the inviter's `membership:proposal:v1` row
//!   (persist's `membership_acceptance::proposal_input`, signed by the
//!   inviting voice through `attestation_emit::produce_row`), with the
//!   founding and the inviting voice's key record;
//! - the answer carries the joiner's `membership:acceptance:v1` row naming
//!   that proposal (`produce::accept_invitation`; in a private room signed by
//!   the room key the joiner joins with, whose `key:record` carries `room`),
//!   that key's record, and the joiner's owner binding at the room's scope
//!   (`produce::owner_binding` with `BindingScope::Community`, the node's
//!   voice by `further_voice`).
//!
//! The inviter's node puts every carried row through persist's door and seats
//! the joiner only by a counted widening citing the ACCEPTANCE
//! (`refs.also.cites`), and only when the acceptance by K answers a proposal
//! this node made for the same room and was held before the proposal's
//! `expires_at`. Nothing else is ever cited in its place.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use anyhow::{anyhow, Result};
use ciris_crypto::xwing::XWingSecretKey;
use ciris_edge::mesh::frame::SealedScope;
use ciris_edge::mesh::mailbox::SendOutcome;
use ciris_edge::mesh::wire::mailbox::MailHost;
use ciris_edge::mesh::wire::rooms::chat_aad;
use ciris_edge::rooms::keys::{KeyName, OpenOutcome, RecipientKey, RoomId, Rooms, RoomsError};
use ciris_edge::store_port::persist::{PersistStore, SealedKv};
use ciris_edge::store_port::PeerRef;
use ciris_persist::ask::produce::{
    self as pr, Change, ContentFacts, Founder, Founding, GrantAt, GrantAxis, GroupKind, KeyRecord,
    Pen, ResignRefs, Retraction, RoomKeyFacts, RoomVoice,
};
use ciris_persist::ask::rows;
use ciris_persist::ask::seats;
use ciris_persist::federation::edition2::emit::{family_of_dimension, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::store::StatementCursor;
use ciris_persist::prelude::{Engine, LocalSigner};
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::room::{
    binding_challenge, binding_challenge_secret, binding_confirm, BindingClaim, BindingContext,
    BindingOpening, ConfirmInput, RoomSealed, INVITATION_INFO,
};
use ciris_verify_core::edition2::{identity_ref, identity_ref_thumbprint, thumbprint, Digest32};

/// The chat content dimension: text, reaction and small inline files ride
/// one row kind, told apart by the sealed inner map's `t`.
pub const CHAT_DIMENSION: &str = "chat:message:v1";
/// A person's display name in a room (0.6.7): a `chat:*` content row whose
/// body is `{t: "name", name}`, signed by the person's key in that room and
/// sealed like a message. The latest row of an author is their name.
pub const NAME_DIMENSION: &str = "chat:name:v1";
/// The longest display name, in characters.
pub const NAME_MAX_CHARS: usize = 64;
/// The file dimension (CC: a file is its own `file:v1` row).
pub const FILE_DIMENSION: &str = "file:v1";
/// The key grant dimension of an epoch key.
pub const KEY_GRANT_DIMENSION: &str = "key_grant:epoch:v1";
/// A removal of a member (`membership:.stage`, stage `removal`).
pub const REMOVAL_DIMENSION: &str = "membership:removal:v1";
/// A member's own resignation (`membership:.stage`, stage `resignation`).
pub const RESIGNATION_DIMENSION: &str = "membership:resignation:v1";
/// The one wrap the rooms use (`edition2::room::ROOM_WRAP_ALGORITHM`).
pub const WRAP_ALGORITHM: &str = "xwing_hpke_aes256_gcm_hkdf_sha256";
/// The largest file carried in a CHAT message's inner map (`{"t":"file"}`).
/// A row is replicated whole to every member. A `file:v1` row never carries
/// bytes (CC: no `data` member): its bytes are one blob on edge's Blobs plane,
/// addressed by `digest`.
///
/// 12 KiB, not the 48 KiB first written: a message row is carried whole on the
/// shaped link, and one with a 40,000-byte file was taken (200) and never
/// reached the other member's node, while 10,000 bytes crossed (harness
/// `codes_file`, 12-06). A message that is taken must arrive.
pub const MAX_INLINE_FILE_BYTES: usize = 12 * 1024;
/// The most bytes a message's file and its words come to together.
pub const MAX_FILE_AND_TEXT_BYTES: usize = 14 * 1024;
/// The largest text body.
pub const MAX_TEXT_BYTES: usize = 16 * 1024;
/// The duty every founding declares, and names its founder for (the server's
/// own founding producer always names a holder for every declared duty).
pub const FOUNDING_DUTY: &str = "moderate";
/// The room's counting rule, one word of CC 3.3.4.
pub const CONSENSUS: &str = "majority";
/// How long an invitation envelope may live, seconds (edge's ceiling).
pub const INVITE_TTL_S: u32 = 7200;
/// How long an invite waits for a contact's device rows it asked for
/// (CIRISServer#921) before refusing as it did without them.
pub const INVITEE_ROWS_WAIT: std::time::Duration = std::time::Duration::from_secs(20);
/// The longest an invitation waits for the invitee's rows in all (the nodes'
/// answers and the rows landing): well inside the 60 s a client waits for an
/// answer, so the person gets a named refusal they can retry, never silence.
pub const INVITE_FETCH_WAIT: std::time::Duration = std::time::Duration::from_secs(30);
/// A wait for a person's rows worth a log line of its own.
const SLOW_FETCH: std::time::Duration = std::time::Duration::from_secs(5);
/// The flat token of a sealed envelope edge will not carry
/// (`SendOutcome::Invalid`, or past `frame::MAX_SEALED_LEN`).
pub const ENVELOPE_INVALID: &str = "mailbox.envelope_invalid";
/// The outcome of a sealed envelope the receiving node refused for its rate
/// (edge 47.5: its own outcome, no longer `no_route`). Edge names no end
/// time; its window is 60 s.
pub const ENVELOPE_RATE_LIMITED: &str = "rate_limited";
/// How long an outbox envelope refused for the rate waits before it is handed
/// over again, given how often it was refused. A refused one is not charged, so
/// asking again costs the budget nothing, and the window may end at any moment:
/// it began with the first envelope of the last minute, not with the refusal.
/// (Until 0.7.10 each waited a whole window from its refusal. A group being
/// made sends more than the 20 a link may in a minute; 73 of 77 refused ones
/// in the rounds of 2026-12-25 went 60 to 88 s later, twice in a row where a
/// yes and then its answer were hit, and whoever had said yes saw nothing.)
fn rate_limited_wait(refused: u32) -> std::time::Duration {
    std::time::Duration::from_secs(match refused {
        0 => 2,
        1 => 4,
        _ => 8,
    })
}

/// Which mail goes first where several wait for the same budget: what somebody
/// waits for (an invitation, a yes and what answers it) before the rows and
/// claims that go along.
fn mail_rank(kind: &str) -> u8 {
    match kind {
        "propose" | "answer" | "acceptance" => 0,
        "invite" | "leave" => 1,
        "binding" => 2,
        _ => 3,
    }
}
/// How long a `membership:proposal:v1` stays open (`expires_at`; persist
/// allows at most 30 days).
pub const PROPOSAL_TTL_MS: u64 = 7 * 24 * 3600 * 1000;
/// The device class this server states on a person's device occurrence.
pub const DEVICE_CLASS: &str = "server";
/// How many identity ids the mailbox keeps for one node: edge's
/// `MAX_RECIPIENTS_PER_FRAME`. A node answers for its person, its own key,
/// and one id per room voice (two on a later device of the person, the pen's
/// key and the voice), so a first device is whole up to 62 rooms and a later
/// device up to 31; a chat of two is a room. Past that the mailbox cuts the
/// list without a refusal, and `answer_for` says so. A later device cannot
/// drop its pen's key from the list: rings and call words are addressed to
/// it (since 0.7.2; [`mailbox_ids`]). The bound is raised by edge, not here.
pub const MAILBOX_IDS_KEPT: usize = crate::gone::edge::mesh::frame::MAX_RECIPIENTS_PER_FRAME;

/// **The identity ids a node hands its mailbox, in the order it hands them**
/// (`RoomsHost::answer_for`). The person's id and the node's own key come
/// first, so the mailbox's bound ([`MAILBOX_IDS_KEPT`]) never cuts them;
/// then each room voice's ids, sorted, each once. `voices` holds one entry
/// per room voice held here: the pen's key id, then the voice's id when it
/// differs (a later device of the person). Both are claimed: a call's ring,
/// its answer, end and decline are sealed to a DEVICE's own room key
/// (`call_ring::send_ring`, since 0.7.2), which on a later device is not its
/// voice's id; the rest of a room's mail is addressed to the voice.
#[must_use]
pub fn mailbox_ids(person: Option<[u8; 32]>, node: Option<[u8; 32]>, voices: &[Vec<[u8; 32]>]) -> Vec<[u8; 32]> {
    let mut out: Vec<[u8; 32]> = Vec::new();
    for id in [person, node].into_iter().flatten() {
        if !out.contains(&id) {
            out.push(id);
        }
    }
    let rest: BTreeSet<[u8; 32]> = voices.iter().flatten().copied().filter(|i| !out.contains(i)).collect();
    out.extend(rest);
    out
}

#[cfg(test)]
mod refused_mail_tests {
    use super::{mail_rank, rate_limited_wait};

    /// A refused letter is there again within seconds of the other side having
    /// room, however often it was refused, and what somebody waits for goes
    /// before what goes along.
    #[test]
    fn a_refused_letter_goes_again_soon_and_in_the_right_order() {
        let waits: Vec<u64> = (0..12).map(|n| rate_limited_wait(n).as_secs()).collect();
        assert_eq!(waits[..3], [2, 4, 8]);
        assert!(waits.iter().all(|w| *w <= 8), "{waits:?}");
        let mut sent = ["rows", "binding", "invite", "answer", "rows", "propose"];
        sent.sort_by_key(|k| mail_rank(k));
        assert_eq!(sent, ["answer", "propose", "invite", "binding", "rows", "rows"]);
    }
}

#[cfg(test)]
mod mailbox_ids_tests {
    use super::{mailbox_ids, MAILBOX_IDS_KEPT};

    fn id(n: u16) -> [u8; 32] {
        let mut b = [0u8; 32];
        b[..2].copy_from_slice(&n.to_be_bytes());
        b
    }

    #[test]
    fn the_person_and_the_node_are_told_first_and_one_room_is_one_id_on_a_first_device() {
        // Ids that sort BEFORE the room ids, and ids that sort after: the
        // order is the list's, never the bytes'.
        let (person, node) = (id(0xFFFF), id(0xFFFE));
        let rooms: Vec<Vec<[u8; 32]>> = (1..=10).map(|n| vec![id(n)]).collect();
        let l = mailbox_ids(Some(person), Some(node), &rooms);
        assert_eq!(&l[..2], &[person, node]);
        assert_eq!(l.len(), 2 + 10, "one id per room on the device that founded each voice");
    }

    #[test]
    fn a_later_device_claims_its_own_key_and_the_voice_in_each_room() {
        // CIRISServer#1073 round 2: a ring is sealed to the device's own room
        // key, the rest of the room's mail to the voice: both are claimed.
        let (person, node) = (id(0x0001), id(0x0002));
        let rooms: Vec<Vec<[u8; 32]>> = (0..10u16).map(|n| vec![id(0x100 + n), id(0x200 + n)]).collect();
        let l = mailbox_ids(Some(person), Some(node), &rooms);
        assert_eq!(&l[..2], &[person, node]);
        assert_eq!(l.len(), 2 + 20, "two ids per room on a later device");
        for r in &rooms {
            assert!(r.iter().all(|i| l.contains(i)), "both the device's key and the voice are claimed");
        }
    }

    #[test]
    fn past_the_bound_the_person_and_the_node_are_still_inside_it() {
        let (person, node) = (id(0xFFFF), id(0xFFFE));
        let rooms: Vec<Vec<[u8; 32]>> = (0..50u16).map(|n| vec![id(0x100 + n), id(0x200 + n)]).collect();
        let l = mailbox_ids(Some(person), Some(node), &rooms);
        assert!(l.len() > MAILBOX_IDS_KEPT, "this list is over the bound: {}", l.len());
        let kept = &l[..MAILBOX_IDS_KEPT];
        assert!(kept.contains(&person) && kept.contains(&node));
    }

    #[test]
    fn an_id_given_twice_is_told_once() {
        let person = id(7);
        let l = mailbox_ids(Some(person), Some(person), &[vec![person, id(8)], vec![id(8)]]);
        assert_eq!(l, vec![person, id(8)]);
        assert_eq!(mailbox_ids(None, None, &[]), Vec::<[u8; 32]>::new());
    }
}
/// The sealed store this module keeps its voices and binding keys in.
const VOICES_FILE: &str = "server-room-voices.db";

// 0.6 rev 19: add a device (the persist half; `crate::add_device` drives it).
mod device_add;
pub(crate) use device_add::device_occurrence_draft;
pub use device_add::{JoinOffer, Seated};

// 0.7.2: this device's seat in the rooms' MLS groups.
mod group_seats;
pub use group_seats::CallSeat;

// 0.7.7: a moderator's flag, its clear, a member's reveal (CIRISServer#911).
mod flags;
pub mod members_check;
/// 0.7.14: the author of what was removed asks another moderator to look again (#1183).
pub mod appeal;
/// 0.7.14: a moderator removes an item for everybody (#910).
pub mod takedown;
/// 0.7.14: what waits for a person's own word (#1183, #1184).
pub mod to_sign;
pub use flags::{FlagView, ItemFlagsView, FLAG_CLASSES};
pub(crate) use flags::flag_family;
// 0.7.7: leaving a room never fails (CIRISServer#1071).
mod leave;
pub use leave::{LeftRoom, Leaving};
// 0.7.7: what a connect request does in the rooms (`crate::connect_requests`).
mod connect;
pub(crate) use connect::{ContactNodeHandler, CONTACT_NODE_KIND};
pub mod one_chat;
/// 0.7.14: a group chooses its moderator, and takes the duty from one (#1183).
pub mod election;
/// Who moderates a room, and a room nobody moderates (CC 4.5.13).
pub mod moderators;
mod pair;
pub(crate) use pair::{Pair, Standing};
// 0.7.7: somebody blocked here who says yes to an older invitation.
mod blocked_answer;
// 0.7.7: who a yes lets into a private room.
mod let_in;
// 0.7.7: mail that a mail node holds goes again until something comes of it.
mod held;
mod pass_steps;
// 0.7.14: what a pass need not do twice.
mod carried;
mod reached;
mod brought_in;
pub use carried::CarriedCounts;
// 0.7.14: the device a person began with speaks with their first key alone.
mod one_key;
// 0.7.14: mail for the person's voice that came to the wrong one of their devices.
mod pass_on;
// 0.7.14: what a removed device held in the rooms.
mod end_room_keys;
pub use end_room_keys::RoomKeysEnd;
pub use one_key::SecondKey;
// 0.7.11: a person's other devices and their contacts' learn where each is.
mod addresses;
pub(crate) mod asked;
pub(crate) use addresses::{AddressesHandler, ADDRESSES_KIND};
// 0.7.11: when a contact that could not be reached is dialled again (#1152).
pub(crate) mod redial;
// 0.7.7: who an invitation is from; the claim is proven first.
mod inviter_proof;
// 0.7.7: which held content row is of which room.
mod content;
// 0.7.7: the rows of a room as last read and opened here.
mod opened;
// 0.7.7: rows that change nothing in the rooms of this device.
mod strangers;
// 0.7.8: the rooms whose names are still to be read, and a name read by the
// rows held (a person's second device showed no contact's name).
mod names_owed;
pub(crate) mod notify;
pub(crate) mod wake;
// 0.7.14: how to wake a device, by sealed mail.
mod wake_mail;
mod waiting;
// 0.7.14: a room key of a further device's own (#1178).
mod own_name;
mod sent_invitations;
mod texts_owed;
// 0.7.8: how a contact first came to this device (`source` on a contact).
mod contact_source;
pub use contact_source::{ContactHow, ContactSource};
pub(crate) use strangers::Mark as ArrivalsMark;
pub(crate) use inviter_proof::{InviterProof, Theirs};
pub(crate) use connect::{EnvelopeState, PairState};
pub(crate) use pair::Listed;
pub use connect::{person_id_reads, PAIR_ROOM_NAME};
use connect::Shown;

// ─── Refusals ───────────────────────────────────────────────────────────────

/// A refusal of a room verb, by stable token.
#[derive(Debug, Clone)]
pub struct Refusal {
    /// The HTTP status.
    pub status: u16,
    /// The stable token.
    pub reason: &'static str,
    /// Words for a log or a person.
    pub detail: String,
    /// For a file that is on its way: how many bytes of it are here, and how
    /// many it has. `None` where that is not known: before its list of pieces
    /// is here, and for a file that comes in one piece.
    pub arriving: Option<(u64, u64)>,
}

impl Refusal {
    pub(crate) fn new(status: u16, reason: &'static str, detail: impl Into<String>) -> Self {
        Self {
            status,
            reason,
            detail: detail.into(),
            arriving: None,
        }
    }

    fn arriving(mut self, here: Option<(u64, u64)>) -> Self {
        self.arriving = here;
        self
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({}): {}", self.reason, self.status, self.detail)
    }
}

/// A refusal whose words are the client's English for `reason` (`text`, the
/// literal the localization guard compares with en.json), with the
/// diagnostic logged here instead of shown.
/// A person's later device cannot found a public room (persist 63.1).
pub const FOUNDER_NEEDS_FIRST_KEY: &str = "community.founder_needs_first_key";

fn said(status: u16, reason: &'static str, text: &'static str, diag: impl std::fmt::Display) -> Refusal {
    tracing::info!(reason, status, detail = %diag, "rooms: refused");
    Refusal::new(status, reason, text)
}

/// [`RoomsHost::counted_cites`]'s answer as a row states it: none named is
/// `NoneCited`, never an empty `Cite`.
fn voice_entries(cites: &[Digest32]) -> pr::VoiceEntries<'_> {
    if cites.is_empty() {
        pr::VoiceEntries::NoneCited
    } else {
        pr::VoiceEntries::Cite(cites)
    }
}

fn store(e: impl std::fmt::Display) -> Refusal {
    Refusal::new(503, "chat.store_unavailable", e.to_string())
}

/// Public rooms are off (Eric, 2026-12-16: "keep public rooms turned off").
pub const PUBLIC_ROOMS_OFF: &str = "community.public_rooms_off";

fn write_failed(what: &str, e: impl std::fmt::Display) -> Refusal {
    Refusal::new(502, "chat.write_failed", format!("{what}: {e}"))
}

/// **The withdrawal of an owner binding addressed to a contact** (CC 2.6.7,
/// CC 2.4.1.1; persist 63.3.1), drafted for `pen` over the person's
/// statement of the binding (`owner_statement`) of `node`. Shared by the
/// contact removal ([`RoomsHost::end_contact`]) and a reset's end of this
/// node's bindings (`owner_binding_ends`), which both end such a binding.
///
/// - The person's own key (`kid` is the person's identity): persist's
///   `claim_withdraw`. `head` as persist's `contact_removal.rs` writes it
///   for the author's own withdrawal: `None`.
/// - A key bound under the person (a device joined by the code, whose pen
///   signs with `iss` the person and `kid` the device):
///   `claim_withdraw_voiced` naming the device's voice head and the answers
///   it landed through (`ask::consent::consent_refs`), so the withdrawal
///   has the device's seat in its own past and reads as the person, not as
///   the bare key (persist's doc of `claim_withdraw_voiced`).
///
/// # Errors
/// The voice head read; the producer's.
pub(crate) async fn addressed_binding_withdrawal<D>(
    dir: &D,
    pen: &Pen,
    node: &str,
    owner_statement: &[u8],
    head: Option<&Digest32>,
    at_ms: u64,
) -> std::result::Result<Draft, String>
where
    D: ciris_persist::federation::FederationDirectory + ?Sized,
{
    let own_ref = identity_ref(&pen.kid);
    if own_ref == pen.iss {
        return pr::claim_withdraw(pen, owner_statement, head, at_ms).map_err(|e| e.to_string());
    }
    let r = ciris_persist::ask::consent::consent_refs(dir, &own_ref, &node.to_owned())
        .await
        .map_err(|e| format!("the voice head of {own_ref}: {e}"))?;
    let cites: Vec<Digest32> = r.voice_cites.iter().map(|c| c.0).collect();
    pr::claim_withdraw_voiced(pen, owner_statement, head, r.voice.as_ref().map(|v| &v.0), &cites, at_ms)
        .map_err(|e| e.to_string())
}

/// What [`RoomsHost::contact_ends`] answers: the latest end of each contact
/// (persist `ContactEnds::latest`), and whether nothing the reading rests on
/// was missing or unjudged.
#[derive(Debug, Clone, Default)]
pub struct ContactEndsRead {
    /// The latest instant each contact was ended, POSIX ms.
    pub latest: BTreeMap<String, u64>,
    /// No row the reading waited on, none it could not judge.
    pub complete: bool,
}

// ─── Small helpers ──────────────────────────────────────────────────────────

/// The head a counted change names and its further ones, as one list.
fn all_heads(head: &Digest32, further: &[Digest32]) -> Vec<Digest32> {
    std::iter::once(*head).chain(further.iter().copied()).collect()
}

pub(crate) fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0)
}

fn rand32() -> Result<[u8; 32]> {
    let mut b = [0u8; 32];
    ciris_crypto::random::fill(&mut b).map_err(|e| anyhow!("rng: {e}"))?;
    Ok(b)
}

fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}

/// A CDE map in the deterministic order.
pub(crate) fn map(members: Vec<(&str, Value)>) -> Value {
    let mut m: Vec<(Value, Value)> = members.into_iter().map(|(k, v)| (t(k), v)).collect();
    m.sort_by_key(|(k, _)| cde::encode(k));
    Value::Map(m)
}

fn text_of(v: &Value, k: &str) -> Option<String> {
    v.get_text(k).and_then(Value::as_text).map(str::to_owned)
}

fn bytes_of(v: &Value, k: &str) -> Option<Vec<u8>> {
    v.get_text(k).and_then(Value::as_bytes).map(<[u8]>::to_vec)
}

/// An occurrence key's own voice that was carried before the identity's
/// voice over the same row: kept by row id until that voice is put
/// (`RoomsHost::carried_occurrence_ok`). Bounded and short-lived.
fn deferred_voices() -> &'static std::sync::Mutex<std::collections::HashMap<[u8; 32], (Vec<u8>, std::time::Instant)>> {
    static D: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<[u8; 32], (Vec<u8>, std::time::Instant)>>> =
        std::sync::OnceLock::new();
    D.get_or_init(Default::default)
}

/// The device each claiming room key named in its claim, by (room, key).
fn claimed_devices() -> &'static std::sync::Mutex<std::collections::HashMap<(String, String), String>> {
    static D: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<(String, String), String>>> =
        std::sync::OnceLock::new();
    D.get_or_init(Default::default)
}

/// A short mark of a binding key, for "already sealed to it".
fn kem_mark(kem: &[u8]) -> String {
    use sha2::Digest as _;
    hex::encode(&sha2::Sha256::digest(kem)[..12])
}

fn row_hex(r: &RowId) -> String {
    hex::encode(r.0)
}

/// A row id from its lowercase hex.
pub fn row_of_hex(s: &str) -> Option<RowId> {
    hex::decode(s).ok()?.try_into().ok().map(RowId)
}

/// The rows a payload names under a `refs` role.
fn ref_of(payload: &Value, role: &str) -> Option<RowId> {
    let r = payload.get_text("refs")?.get_text(role)?;
    digest_of_ref(r).map(RowId)
}

fn digest_of_ref(v: &Value) -> Option<Digest32> {
    // A row reference is `[label, [-16, bytes32]]` or `[-16, bytes32]`.
    let a = v.as_array()?;
    match a {
        [_, inner] if inner.as_array().is_some() => digest_of_ref(inner),
        [_, b] => b.as_bytes()?.try_into().ok(),
        _ => None,
    }
}

// ─── A pen: a composite key that signs persist's drafts ─────────────────────

/// A signer and the pen persist drafts for.
#[derive(Clone)]
pub struct Writer {
    signer: Arc<LocalSigner>,
    /// The pen (`kid`, `iss`).
    pub pen: Pen,
}

impl Writer {
    /// The writer of a composite signer (its identity reference is its own
    /// key's: a person who never rotated, or a room key).
    ///
    /// # Errors
    /// A signer with no ML-DSA half.
    pub async fn of(signer: Arc<LocalSigner>) -> Result<Self> {
        let key = ciris_persist::federation::edition2::produce::composite_public_key(&signer)
            .await
            .map_err(|e| anyhow!("composite key: {e}"))?;
        let kid = thumbprint(&key);
        Ok(Self {
            signer,
            pen: Pen {
                kid,
                iss: identity_ref(&kid),
            },
        })
    }

    /// The signer.
    #[must_use]
    pub fn signer(&self) -> &LocalSigner {
        &self.signer
    }

    /// The identity reference.
    #[must_use]
    pub fn iss(&self) -> &str {
        &self.pen.iss
    }

    /// The identity reference of the key that signs: this device's own where
    /// [`Self::iss`] is the person whose list it is on.
    #[must_use]
    pub fn key_ref(&self) -> String {
        identity_ref(&self.pen.kid)
    }

    /// Sign a draft into a statement.
    ///
    /// # Errors
    /// The signer's.
    pub async fn sign(&self, d: &Draft) -> Result<Vec<u8>> {
        let sig = self
            .signer
            .sign_composite(&d.sig_structure)
            .await
            .map_err(|e| anyhow!("sign: {e}"))?;
        Ok(d.assemble(sig))
    }

    /// Sign a blind draft (persist 62.0.4 `BlindDraft::assemble`): the
    /// statement to put, its disclosures presented in `sd_claims`, so the
    /// door keeps the set and stores the statement bare.
    pub async fn sign_blind(&self, d: &ciris_persist::federation::erasable::BlindDraft) -> Result<Vec<u8>> {
        let sig = self
            .signer
            .sign_composite(d.sig_structure())
            .await
            .map_err(|e| anyhow!("sign: {e}"))?;
        Ok(d.assemble(sig))
    }
}

// ─── Voices: this node's room keys, sealed at rest ──────────────────────────

/// One room key of a person in one private room.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct Voice {
    /// The room's group id.
    pub group: String,
    /// The person the key speaks for (never on a row).
    pub person: String,
    ed_seed: String,
    pqc_seed: String,
    xwing_seed: String,
    nonce: String,
    /// The key's own `key:record` row (the voice head), hex.
    pub record_row: String,
    /// The record statement, hex (carried in an answer envelope).
    pub record_statement: String,
    /// The person's voice this key is a FURTHER key of (a later device's own
    /// room key, CC 3.3.6.4): the key signs as that voice (`iss` = the voice,
    /// `kid` = this key). `None` for a voice's first key.
    #[serde(default)]
    pub of_voice: Option<String>,
}

impl std::fmt::Debug for Voice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Voice")
            .field("group", &self.group)
            .finish_non_exhaustive()
    }
}

fn h32(s: &str) -> Result<[u8; 32]> {
    hex::decode(s)?
        .try_into()
        .map_err(|_| anyhow!("not 32 bytes"))
}

impl Voice {
    fn signer(&self) -> Result<Arc<LocalSigner>> {
        let ed = ed25519_dalek::SigningKey::from_bytes(&h32(&self.ed_seed)?);
        let alias = format!("room-voice-{}", &self.group);
        let pqc = ciris_keyring::MlDsa65SoftwareSigner::from_seed_bytes(
            &h32(&self.pqc_seed)?,
            format!("{alias}-pqc"),
        )
        .map_err(|e| anyhow!("room key pqc: {e}"))?;
        Ok(Arc::new(LocalSigner::from_parts(
            ed,
            alias.clone(),
            Some(Arc::new(pqc)),
            Some(format!("{alias}-pqc")),
        )))
    }

    /// The writer of this room key.
    ///
    /// # Errors
    /// A corrupt seed.
    pub async fn writer(&self) -> Result<Writer> {
        let mut w = Writer::of(self.signer()?).await?;
        if let Some(v) = &self.of_voice {
            w.pen.iss = v.clone();
        }
        Ok(w)
    }

    /// The identity this room key signs as ([`Self::writer`]'s `iss`). It is
    /// the thumbprint of a key derived from the seeds (an ML-DSA key pair each
    /// time), it never changes, and the room list asks it several times a
    /// room: it is derived once per process, by the key's own record row.
    async fn iss(&self) -> Result<String> {
        if let Some(v) = &self.of_voice {
            return Ok(v.clone());
        }
        static KNOWN: Mutex<BTreeMap<String, String>> = Mutex::new(BTreeMap::new());
        let known = || KNOWN.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(iss) = known().get(&self.record_row).cloned() {
            return Ok(iss);
        }
        let iss = self.writer().await?.pen.iss;
        if !self.record_row.is_empty() {
            known().insert(self.record_row.clone(), iss.clone());
        }
        Ok(iss)
    }

    fn xwing(&self) -> Result<XWingSecretKey> {
        Ok(XWingSecretKey::from_seed(h32(&self.xwing_seed)?))
    }

    /// The X-Wing public key (1216 bytes).
    ///
    /// # Errors
    /// A corrupt seed.
    pub fn kem_pub(&self) -> Result<Vec<u8>> {
        Ok(self.xwing()?.public_key().as_bytes().to_vec())
    }

    /// The voice head (the key's own record row).
    ///
    /// # Errors
    /// A corrupt store.
    pub fn head(&self) -> Result<Digest32> {
        h32(&self.record_row)
    }
}

/// The sealed store of voices and of the person's room-binding key.
/// One envelope in the outbox ([`Voices::put_outbox`]): the sealed bytes as
/// they were handed to edge, so a later send is the SAME envelope under the
/// same id (a receiver that already took it answers as before and never
/// stores it twice).
#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct Outgoing {
    /// The envelope id (hex).
    id: String,
    /// The recipient id (hex).
    rcpt: String,
    /// The sealed bytes (hex).
    sealed: String,
    /// The envelope's kind (`invite`, `answer`, `propose`, ...), for the log.
    kind: String,
    /// When its life ends (ms).
    expires_ms: u64,
    /// The room it is about, and the room key it is from or for (`held::about`).
    #[serde(default)]
    room: String,
    #[serde(default)]
    key: String,
    /// An answer that says yes.
    #[serde(default)]
    yes: bool,
    /// When a mail node was read to hold it; it may go again (`held`).
    #[serde(default)]
    held_ms: Option<u64>,
    /// How often it went again.
    #[serde(default)]
    repeats: u32,
    /// The envelope id it went under last, when not `id`.
    #[serde(default)]
    sent_as: Option<String>,
}

/// Whether the keyring reaches a usable TPM here (Linux, through its plugin).
/// Elsewhere this isn't asked.
fn chip_is_here() -> bool {
    #[cfg(target_os = "linux")]
    return ciris_keyring::tpm_plugin::TpmPlugin::load().is_ok_and(|p| p.available());
    #[cfg(not(target_os = "linux"))]
    false
}

pub struct Voices {
    kv: SealedKv,
    /// The `pairgroup/` facts (room of two → person), read from the store once
    /// and kept: they are asked for with every row of the chat list, and each
    /// reading of them opens every one. Written only by `note_pair_room`.
    pairs: tokio::sync::Mutex<Option<Arc<BTreeMap<String, String>>>>,
}

impl Voices {
    async fn open(engine: &Arc<Engine>, data_dir: &std::path::Path) -> Result<Self> {
        std::fs::create_dir_all(data_dir).map_err(|e| anyhow!("data dir: {e}"))?;
        let store = PersistStore::new(Arc::clone(engine));
        let kv = SealedKv::open(&store, data_dir.join(VOICES_FILE))
            .await
            .map_err(|e| anyhow!("sealed voices store: {e}"))?;
        if !kv.custody().starts_with("Hardware:") && chip_is_here() {
            // Said once a start: the home looks sealed (the node's own key is under
            // the chip), and what lies in this store is not.
            tracing::warn!(
                key_store = kv.custody(),
                "this device has a security chip, and this home's sealed store does not lie under it: a home gets the \
                 one or the other at its first start and keeps it, and this one's root is in software"
            );
        }
        Ok(Self { kv, pairs: tokio::sync::Mutex::new(None) })
    }

    async fn get(&self, group: &str) -> Result<Option<Voice>> {
        let Some(v) = self
            .kv
            .get(format!("voice/{group}").as_bytes())
            .await
            .map_err(|e| anyhow!("{e}"))?
        else {
            return Ok(None);
        };
        Ok(Some(serde_json::from_slice(&v)?))
    }

    async fn put(&self, v: &Voice) -> Result<()> {
        self.kv
            .put(
                format!("voice/{}", v.group).as_bytes(),
                &serde_json::to_vec(v)?,
            )
            .await
            .map_err(|e| anyhow!("{e}"))
    }

    /// Every room key held here, less those of rooms the person left on this
    /// device (CIRISServer#1071: a room left is not read, claimed, granted or
    /// seated for here again; [`Self::get`] still reads its key, to sign the
    /// resignation).
    async fn all(&self) -> Result<Vec<Voice>> {
        let left = self.left_groups().await?;
        Ok(self.all_with_left().await?.into_iter().filter(|v| !left.contains(&v.group)).collect())
    }

    /// Every room key held here, those of rooms left included.
    async fn all_with_left(&self) -> Result<Vec<Voice>> {
        let rows = self.kv.list(b"voice/").await.map_err(|e| anyhow!("{e}"))?;
        rows.into_iter()
            .map(|(_, v)| serde_json::from_slice(&v).map_err(Into::into))
            .collect()
    }

    /// The person's DEVICE key on this node (a composite key, `identity_type`
    /// `user`, never the node key): the occurrence key of the person's
    /// `identity:occurrence` (device under person) that carries this
    /// device's `room_binding_xwing_pubkey`. Minted here once, sealed at rest.
    /// Whether a device key of `person` was ever minted here.
    async fn has_device(&self, person: &str) -> Result<bool> {
        let k = format!("device/{person}");
        Ok(self.kv.get(k.as_bytes()).await.map_err(|e| anyhow!("{e}"))?.is_some())
    }

    async fn device(&self, person: &str) -> Result<Arc<LocalSigner>> {
        Ok(self.device_minting(person).await?.0)
    }

    /// [`Self::device`], and whether the key was minted by this call.
    async fn device_minting(&self, person: &str) -> Result<(Arc<LocalSigner>, bool)> {
        let k = format!("device/{person}");
        let (seeds, minted) = match self.kv.get(k.as_bytes()).await.map_err(|e| anyhow!("{e}"))? {
            Some(s) => (s, false),
            None => {
                let mut s = rand32()?.to_vec();
                s.extend(rand32()?);
                self.kv.put(k.as_bytes(), &s).await.map_err(|e| anyhow!("{e}"))?;
                (s, true)
            }
        };
        Ok((device_signer_of(&seeds)?, minted))
    }

    /// Retire the device key `key` if it is the one kept here: its seeds move
    /// out of `device/` to `retired-device/{person}/{key}` (kept, never used
    /// again, and no longer reported to persist), so the person's next use
    /// on this node mints a fresh device key. The person whose key it was.
    async fn retire_device(&self, key: &str) -> Result<Option<String>> {
        let rows = self.kv.list(b"device/").await.map_err(|e| anyhow!("{e}"))?;
        for (k, seeds) in rows {
            if Writer::of(device_signer_of(&seeds)?).await?.pen.iss != key {
                continue;
            }
            let person = String::from_utf8_lossy(&k).trim_start_matches("device/").to_owned();
            let kept = format!("retired-device/{person}/{key}");
            self.kv.put(kept.as_bytes(), &seeds).await.map_err(|e| anyhow!("{e}"))?;
            self.kv.delete(&k).await.map_err(|e| anyhow!("{e}"))?;
            return Ok(Some(person));
        }
        Ok(None)
    }

    /// The identity references of every key a person speaks with from here: a
    /// device key kept here, and a first key that lives here
    /// ([`one_key`]). What persist is told (`Engine::set_local_device_keys`).
    async fn device_keys(&self) -> Result<BTreeSet<String>> {
        let rows = self.kv.list(b"device/").await.map_err(|e| anyhow!("{e}"))?;
        let first = one_key::first_here("");
        let firsts = self.kv.list(format!("flag/{first}").as_bytes()).await.map_err(|e| anyhow!("{e}"))?;
        let mut out: BTreeSet<String> =
            firsts.iter().filter_map(|(k, _)| Some(String::from_utf8_lossy(k).split_once(&first)?.1.to_owned())).collect();
        for (_, seeds) in rows {
            out.insert(Writer::of(device_signer_of(&seeds)?).await?.pen.iss);
        }
        Ok(out)
    }
}

/// Whom a row speaks as ([`RoomsHost::speaks_as`]).
#[derive(Clone, Debug, PartialEq, Eq)]
enum SpeaksAs {
    /// A key in no roster (an agent): no voice head.
    Public,
    /// A room key in a private room: its voice roster's head.
    Private(Digest32),
    /// A key of a person's device list: that list's head, and the answers
    /// its place landed through.
    Roster(ciris_persist::ask::produce::SignerVoice),
}

impl SpeaksAs {
    fn room_voice(&self) -> RoomVoice<'_> {
        match self {
            Self::Public => RoomVoice::Public,
            Self::Private(h) => RoomVoice::Private(h),
            Self::Roster(v) => v.room_voice(),
        }
    }
}

/// Log what a withdrawal sweep did; warn while withdrawals wait for the
/// device keys (persist was not told them on this engine).
fn log_withdrawal_sweep(what: &'static str, keys: usize, w: &ciris_persist::engine::WithdrawalSweep) {
    let keys = (keys != usize::MAX).then_some(keys);
    if w.waiting_for_device_keys > 0 {
        tracing::warn!(
            keys, read = w.read, settled = w.settled, waiting = w.waiting, failed = w.failed, skipped = w.skipped,
            waiting_for_device_keys = w.waiting_for_device_keys,
            "{what}: withdrawals wait for this node's device keys"
        );
    } else {
        tracing::info!(
            keys, read = w.read, settled = w.settled, waiting = w.waiting, failed = w.failed, skipped = w.skipped,
            "{what}"
        );
    }
}

/// A device key from its sealed seeds (Ed25519 ‖ ML-DSA-65).
fn own_keys_cell() -> &'static std::sync::Mutex<Option<BTreeSet<String>>> {
    static K: std::sync::OnceLock<std::sync::Mutex<Option<BTreeSet<String>>>> = std::sync::OnceLock::new();
    K.get_or_init(|| std::sync::Mutex::new(None))
}

/// The keys this node reported as its device's (`report_device_keys`), for a
/// reading of this device's own (persist 63.1 `Reader::of_keys`, as edge
/// reads): one key reads as this device, several or none as everyone's.
pub(crate) fn own_keys() -> Option<BTreeSet<String>> {
    own_keys_cell().lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
}

fn device_signer_of(seeds: &[u8]) -> Result<Arc<LocalSigner>> {
    if seeds.len() != 64 {
        return Err(anyhow!("device seeds"));
    }
    let ed: [u8; 32] = seeds[..32].try_into().map_err(|_| anyhow!("device seed"))?;
    let pq: [u8; 32] = seeds[32..].try_into().map_err(|_| anyhow!("device seed"))?;
    let alias = "person-device".to_owned();
    let pqc = ciris_keyring::MlDsa65SoftwareSigner::from_seed_bytes(&pq, format!("{alias}-pqc"))
        .map_err(|e| anyhow!("device key pqc: {e}"))?;
    Ok(Arc::new(LocalSigner::from_parts(
        ed25519_dalek::SigningKey::from_bytes(&ed),
        alias.clone(),
        Some(Arc::new(pqc)),
        Some(format!("{alias}-pqc")),
    )))
}

impl Voices {

    /// The person's room-binding X-Wing key: the key an invitation to them
    /// is sealed to. Minted here once, sealed at rest.
    async fn binding(&self, person: &str) -> Result<XWingSecretKey> {
        let k = format!("binding/{person}");
        if let Some(seed) = self.kv.get(k.as_bytes()).await.map_err(|e| anyhow!("{e}"))? {
            let s: [u8; 32] = seed.try_into().map_err(|_| anyhow!("binding seed"))?;
            return Ok(XWingSecretKey::from_seed(s));
        }
        let seed = rand32()?;
        self.kv
            .put(k.as_bytes(), &seed)
            .await
            .map_err(|e| anyhow!("{e}"))?;
        Ok(XWingSecretKey::from_seed(seed))
    }

    async fn put_invite(&self, inv: &Invitation) -> Result<()> {
        self.kv
            .put(
                format!("invite/{}", inv.room).as_bytes(),
                &serde_json::to_vec(inv)?,
            )
            .await
            .map_err(|e| anyhow!("{e}"))
    }

    async fn invites(&self) -> Result<Vec<Invitation>> {
        let rows = self.kv.list(b"invite/").await.map_err(|e| anyhow!("{e}"))?;
        rows.into_iter()
            .map(|(_, v)| serde_json::from_slice(&v).map_err(Into::into))
            .collect()
    }

    async fn pair_with(&self, group: &str) -> Result<Option<String>> {
        Ok(self.pair_rooms().await?.get(group).cloned())
    }

    /// The invitation sent for proposal `row`: its recipient and plaintext,
    /// so it can be sealed again to a device of the invitee that went live
    /// after it left (CIRISServer#982, persist `owed_by` InvitationSeal).
    async fn put_invitation(&self, row: &str, rcpt: &[u8; 32], pt: &[u8]) -> Result<()> {
        let mut v = rcpt.to_vec();
        v.extend_from_slice(pt);
        self.kv.put(format!("invitation/{row}").as_bytes(), &v).await.map_err(|e| anyhow!("{e}"))
    }

    async fn invitation(&self, row: &str) -> Result<Option<([u8; 32], Vec<u8>)>> {
        let Some(v) = self.kv.get(format!("invitation/{row}").as_bytes()).await.map_err(|e| anyhow!("{e}"))? else {
            return Ok(None);
        };
        if v.len() < 32 {
            return Ok(None);
        }
        let mut r = [0u8; 32];
        r.copy_from_slice(&v[..32]);
        Ok(Some((r, v[32..].to_vec())))
    }

    async fn put_proposal(&self, row: &str, p: &Proposed) -> Result<()> {
        self.kv
            .put(format!("proposal/{row}").as_bytes(), &serde_json::to_vec(p)?)
            .await
            .map_err(|e| anyhow!("{e}"))
    }

    /// Every proposal this node made, by its row id.
    async fn proposals(&self) -> Result<Vec<(String, Proposed)>> {
        let kept = self.kv.list(b"proposal/").await.map_err(|e| anyhow!("{e}"))?;
        Ok(kept
            .into_iter()
            .filter_map(|(k, v)| {
                let row = String::from_utf8(k).ok()?.strip_prefix("proposal/")?.to_owned();
                Some((row, serde_json::from_slice(&v).ok()?))
            })
            .collect())
    }

    async fn proposal(&self, row: &str) -> Result<Option<Proposed>> {
        let Some(v) = self
            .kv
            .get(format!("proposal/{row}").as_bytes())
            .await
            .map_err(|e| anyhow!("{e}"))?
        else {
            return Ok(None);
        };
        Ok(Some(serde_json::from_slice(&v)?))
    }

    /// The in-room owner binding statements this node's voice in `group`
    /// wrote (the room key's statement and the node's voice), when written.
    async fn in_room(&self, group: &str) -> Result<Option<Vec<Vec<u8>>>> {
        let Some(v) = self
            .kv
            .get(format!("inroom/{group}").as_bytes())
            .await
            .map_err(|e| anyhow!("{e}"))?
        else {
            return Ok(None);
        };
        let hexes: Vec<String> = serde_json::from_slice(&v)?;
        Ok(Some(hexes.iter().map(hex::decode).collect::<Result<_, _>>()?))
    }

    async fn put_in_room(&self, group: &str, sts: &[Vec<u8>]) -> Result<()> {
        let hexes: Vec<String> = sts.iter().map(hex::encode).collect();
        self.kv
            .put(format!("inroom/{group}").as_bytes(), &serde_json::to_vec(&hexes)?)
            .await
            .map_err(|e| anyhow!("{e}"))
    }

    /// A private room's accepted invitation, kept until the inviter's
    /// proposal of this node's room key arrives: the inviting voice and its
    /// X-Wing key (hex), where the room key's acceptance is sent.
    async fn put_accepted(&self, room: &str, inviter: &str, inviter_kem_hex: &str) -> Result<()> {
        self.kv
            .put(
                format!("accepted/{room}").as_bytes(),
                &serde_json::to_vec(&(inviter, inviter_kem_hex))?,
            )
            .await
            .map_err(|e| anyhow!("{e}"))?;
        self.put_accepted_at(room, now_ms()).await
    }

    /// Drop a private room's accepted invitation: its room key is seated,
    /// or the invitation's life ended.
    async fn drop_accepted(&self, room: &str) -> Result<()> {
        self.kv
            .delete(format!("accepted/{room}").as_bytes())
            .await
            .map_err(|e| anyhow!("{e}"))?;
        self.kv
            .delete(format!("accepted_at/{room}").as_bytes())
            .await
            .map_err(|e| anyhow!("{e}"))
    }

    /// The proposal (row id, hex) this node's room key in `room` already
    /// accepted: a second copy of it is skipped.
    async fn answered(&self, room: &str) -> Result<Option<String>> {
        Ok(self
            .kv
            .get(format!("answered/{room}").as_bytes())
            .await
            .map_err(|e| anyhow!("{e}"))?
            .map(|v| String::from_utf8_lossy(&v).into_owned()))
    }

    async fn put_answered(&self, room: &str, proposal_hex: &str) -> Result<()> {
        self.kv
            .put(format!("answered/{room}").as_bytes(), proposal_hex.as_bytes())
            .await
            .map_err(|e| anyhow!("{e}"))
    }

    /// When this node's owner accepted `room`'s invitation (ms). Absent for
    /// an acceptance kept by a build before 0.6.7.
    async fn accepted_at(&self, room: &str) -> Result<Option<u64>> {
        Ok(self
            .kv
            .get(format!("accepted_at/{room}").as_bytes())
            .await
            .map_err(|e| anyhow!("{e}"))?
            .and_then(|v| String::from_utf8_lossy(&v).parse().ok()))
    }

    async fn put_accepted_at(&self, room: &str, at_ms: u64) -> Result<()> {
        self.kv
            .put(format!("accepted_at/{room}").as_bytes(), at_ms.to_string().as_bytes())
            .await
            .map_err(|e| anyhow!("{e}"))
    }

    /// A sealed envelope this node was asked to send, kept until edge says
    /// it was delivered or held, or its life ends (CIRISServer#962: edge
    /// keeps an outstanding envelope in memory only, so a node killed with
    /// one outstanding lost it, and nobody sent it again).
    async fn put_outbox(&self, e: &Outgoing) -> Result<()> {
        self.kv
            .put(format!("outbox/{}", e.id).as_bytes(), &serde_json::to_vec(e)?)
            .await
            .map_err(|e| anyhow!("{e}"))
    }

    async fn drop_outbox(&self, id: &str) -> Result<()> {
        self.kv
            .delete(format!("outbox/{id}").as_bytes())
            .await
            .map_err(|e| anyhow!("{e}"))
    }

    async fn outbox(&self) -> Result<Vec<Outgoing>> {
        let rows = self.kv.list(b"outbox/").await.map_err(|e| anyhow!("{e}"))?;
        Ok(rows
            .into_iter()
            .filter_map(|(_, v)| serde_json::from_slice(&v).ok())
            .collect())
    }

    async fn accepted(&self, room: &str) -> Result<Option<(String, String)>> {
        let Some(v) = self
            .kv
            .get(format!("accepted/{room}").as_bytes())
            .await
            .map_err(|e| anyhow!("{e}"))?
        else {
            return Ok(None);
        };
        Ok(Some(serde_json::from_slice(&v)?))
    }

    /// The admitted-row cursor (rev 14): the position in persist's
    /// `edition2_statements_since` this node's admitted-row hook has acted
    /// through. Saved after the hook ran, so no item is dropped by a restart.
    async fn admitted_cursor(&self) -> Result<Option<StatementCursor>> {
        let Some(v) = self.kv.get(b"admitted/cursor").await.map_err(|e| anyhow!("{e}"))? else {
            return Ok(None);
        };
        let (admitted_us, id): (i64, String) = serde_json::from_slice(&v)?;
        Ok(Some(StatementCursor { admitted_us, statement_id: h32(&id)? }))
    }

    async fn put_admitted_cursor(&self, c: &StatementCursor) -> Result<()> {
        self.kv
            .put(b"admitted/cursor", &serde_json::to_vec(&(c.admitted_us, hex::encode(c.statement_id)))?)
            .await
            .map_err(|e| anyhow!("{e}"))
    }

    /// Whether this node already closed the room's keys for the concluded
    /// removal `row` (rev 14: once per removal, whichever path saw it).
    async fn removal_closed(&self, row: &str) -> Result<bool> {
        Ok(self
            .kv
            .get(format!("removal_closed/{row}").as_bytes())
            .await
            .map_err(|e| anyhow!("{e}"))?
            .is_some())
    }

    async fn mark_removal_closed(&self, row: &str) -> Result<()> {
        self.kv
            .put(format!("removal_closed/{row}").as_bytes(), b"1")
            .await
            .map_err(|e| anyhow!("{e}"))
    }

    /// The contact code a node was added by: kept so the node can be dialled
    /// again (a code's address is the only link to a node no mesh lists).
    async fn put_contact_code(&self, node: &str, code: &str) -> Result<()> {
        self.kv
            .put(format!("contactcode/{node}").as_bytes(), code.as_bytes())
            .await
            .map_err(|e| anyhow!("{e}"))
    }

    async fn contact_code(&self, node: &str) -> Result<Option<String>> {
        Ok(self
            .kv
            .get(format!("contactcode/{node}").as_bytes())
            .await
            .map_err(|e| anyhow!("{e}"))?
            .and_then(|v| String::from_utf8(v).ok()))
    }

    /// Every node a contact code is kept for.
    async fn contact_code_nodes(&self) -> Result<Vec<String>> {
        let rows = self.kv.list(b"contactcode/").await.map_err(|e| anyhow!("{e}"))?;
        Ok(rows
            .into_iter()
            .filter_map(|(k, _)| String::from_utf8(k).ok())
            .filter_map(|k| k.strip_prefix("contactcode/").map(str::to_owned))
            .collect())
    }

    async fn put_kept_bindings(&self, kept: &crate::room_binding::KeptBindings) -> Result<()> {
        let bytes = serde_json::to_vec(kept).map_err(|e| anyhow!("{e}"))?;
        self.kv.put(b"bindings/kept", &bytes).await.map_err(|e| anyhow!("{e}"))
    }

    async fn kept_bindings(&self) -> Result<Option<crate::room_binding::KeptBindings>> {
        Ok(self
            .kv
            .get(b"bindings/kept")
            .await
            .map_err(|e| anyhow!("{e}"))?
            .and_then(|v| serde_json::from_slice(&v).ok()))
    }

    /// Whether this person's device rows were already addressed to `contact`.
    async fn addressed_to(&self, person: &str, contact: &str) -> Result<bool> {
        Ok(self
            .kv
            .get(format!("addressed/{person}/{contact}").as_bytes())
            .await
            .map_err(|e| anyhow!("{e}"))?
            .is_some())
    }

    /// Whether `person` removed `contact` on this node (a contact adopted
    /// from the person's other devices is then not adopted again here).
    async fn contact_removed(&self, person: &str, contact: &str) -> Result<bool> {
        Ok(self
            .kv
            .get(format!("contact_removed/{person}/{contact}").as_bytes())
            .await
            .map_err(|e| anyhow!("{e}"))?
            .is_some())
    }

    /// When `person` removed `contact` on this node, POSIX ms. A mark kept
    /// before 0.7.7 (value `1`) states no instant: read as never, so a
    /// contact removed then is adopted back only by an add here.
    async fn contact_removed_at(&self, person: &str, contact: &str) -> Result<Option<u64>> {
        Ok(self
            .kv
            .get(format!("contact_removed/{person}/{contact}").as_bytes())
            .await
            .map_err(|e| anyhow!("{e}"))?
            .map(|v| {
                String::from_utf8(v)
                    .ok()
                    .and_then(|s| s.trim().parse::<u64>().ok())
                    .filter(|at| *at > 1)
                    .unwrap_or(u64::MAX)
            }))
    }

    async fn set_contact_removed(&self, person: &str, contact: &str, removed: bool) -> Result<()> {
        let k = format!("contact_removed/{person}/{contact}");
        if removed {
            // The instant of the removal (CIRISServer#956, CC 2.6.8): a later
            // acceptance on any device of the person brings the contact back.
            let at = now_ms().to_string();
            self.kv.put(k.as_bytes(), at.as_bytes()).await.map_err(|e| anyhow!("{e}"))
        } else {
            self.kv.delete(k.as_bytes()).await.map_err(|e| anyhow!("{e}")).map(|_| ())
        }
    }

    /// When `person` last accepted `contact` on this device, POSIX ms
    /// ([`RoomsHost::contact_accepted_at`]).
    async fn contact_accepted(&self, person: &str, contact: &str) -> Result<Option<u64>> {
        Ok(self
            .kv
            .get(format!("contact_accepted/{person}/{contact}").as_bytes())
            .await
            .map_err(|e| anyhow!("{e}"))?
            .and_then(|v| String::from_utf8(v).ok())
            .and_then(|s| s.trim().parse().ok()))
    }

    /// Keep (`Some`) or drop (`None`) the instant `person` accepted `contact`.
    async fn set_contact_accepted(&self, person: &str, contact: &str, at_ms: Option<u64>) -> Result<()> {
        let k = format!("contact_accepted/{person}/{contact}");
        match at_ms {
            Some(at) => {
                let v = at.to_string();
                self.kv.put(k.as_bytes(), v.as_bytes()).await.map_err(|e| anyhow!("{e}"))
            }
            None => self.kv.delete(k.as_bytes()).await.map_err(|e| anyhow!("{e}")).map(|_| ()),
        }
    }

    /// Forget that this person's rows were addressed to `contact`, so adding
    /// the contact again writes them again ([`RoomsHost::address_to_contact`]).
    async fn clear_addressed_to(&self, person: &str, contact: &str) -> Result<()> {
        self.kv
            .delete(format!("addressed/{person}/{contact}").as_bytes())
            .await
            .map_err(|e| anyhow!("{e}"))
            .map(|_| ())
    }

    /// The contact requests `owner` ignored on this device: (the request's
    /// `grant_attestation_id`, the requester).
    async fn contact_request_ignores(&self, owner: &str) -> Result<Vec<(String, String)>> {
        let prefix = format!("contact_ignored/{owner}/");
        let rows = self.kv.list(prefix.as_bytes()).await.map_err(|e| anyhow!("{e}"))?;
        Ok(rows
            .into_iter()
            .filter_map(|(k, v)| {
                let k = String::from_utf8(k).ok()?;
                let grant = k.strip_prefix(&prefix)?.to_owned();
                Some((grant, String::from_utf8_lossy(&v).into_owned()))
            })
            .collect())
    }

    /// Keep (`Some(requester)`) or drop (`None`) an ignore of one request.
    async fn set_contact_request_ignored(&self, owner: &str, grant: &str, requester: Option<&str>) -> Result<()> {
        let k = format!("contact_ignored/{owner}/{grant}");
        match requester {
            Some(r) => self.kv.put(k.as_bytes(), r.as_bytes()).await.map_err(|e| anyhow!("{e}")),
            None => self.kv.delete(k.as_bytes()).await.map_err(|e| anyhow!("{e}")).map(|_| ()),
        }
    }

    /// The person's public owner binding of `node`, as the device that let it in
    /// signed it: used when the owner announces this node, and not before.
    async fn announcement(&self, node: &str) -> Result<Option<Vec<u8>>> {
        self.kv.get(format!("announcement/{node}").as_bytes()).await.map_err(|e| anyhow!("{e}"))
    }

    async fn keep_announcement(&self, node: &str, statement: &[u8]) -> Result<()> {
        self.kv.put(format!("announcement/{node}").as_bytes(), statement).await.map_err(|e| anyhow!("{e}"))
    }

    /// A one-way local mark.
    async fn flag(&self, name: &str) -> Result<bool> {
        Ok(self.kv.get(format!("flag/{name}").as_bytes()).await.map_err(|e| anyhow!("{e}"))?.is_some())
    }

    async fn set_flag(&self, name: &str) -> Result<()> {
        self.kv.put(format!("flag/{name}").as_bytes(), b"1").await.map_err(|e| anyhow!("{e}"))
    }

    async fn mark_addressed_to(&self, person: &str, contact: &str) -> Result<()> {
        self.kv
            .put(format!("addressed/{person}/{contact}").as_bytes(), b"1")
            .await
            .map_err(|e| anyhow!("{e}"))
    }

    async fn drop_invite(&self, room: &str) -> Result<()> {
        self.kv
            .delete(format!("invite/{room}").as_bytes())
            .await
            .map_err(|e| anyhow!("{e}"))
    }

    /// Display names kept here (`name/...`, 0.6.7): see [`Names`].
    async fn name_get(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .kv
            .get(key.as_bytes())
            .await
            .map_err(|e| anyhow!("{e}"))?
            .map(|v| String::from_utf8_lossy(&v).into_owned()))
    }

    async fn name_put(&self, key: &str, value: &str) -> Result<()> {
        self.kv
            .put(key.as_bytes(), value.as_bytes())
            .await
            .map_err(|e| anyhow!("{e}"))
    }

    async fn name_del(&self, key: &str) -> Result<()> {
        self.kv.delete(key.as_bytes()).await.map_err(|e| anyhow!("{e}"))
    }

    async fn name_list(&self) -> Result<Vec<(String, String)>> {
        let rows = self.kv.list(b"name/").await.map_err(|e| anyhow!("{e}"))?;
        Ok(rows
            .into_iter()
            .map(|(k, v)| (String::from_utf8_lossy(&k).into_owned(), String::from_utf8_lossy(&v).into_owned()))
            .collect())
    }
}

/// The display names this node keeps, read from the sealed store once and
/// held in memory so a row can be named without a read.
///
/// A name is a LABEL, never an identity: two people may use the same one.
/// - `own`: what each owner here calls themselves (`name/self/{owner}`); an
///   empty value is a name that was cleared.
/// - `given`: what another person calls themselves, as their own signed
///   `chat:name:v1` row in a room shared with them said
///   (`name/given/{person}` = `{at_ms}\n{name}`).
/// - `alias`: what an owner here calls another person
///   (`name/alias/{owner}/{person}`); it wins over `given` for that owner.
/// - `room`: what an owner here calls a room (`name/room/{owner}/{group}`).
#[derive(Default)]
struct Names {
    own: BTreeMap<String, String>,
    given: BTreeMap<String, (u64, String)>,
    alias: BTreeMap<(String, String), String>,
    room: BTreeMap<(String, String), String>,
}

/// A display name as typed: trimmed; `None` when empty.
///
/// # Errors
/// A token: longer than [`NAME_MAX_CHARS`], or it holds a control character.
pub fn clean_name(raw: &str) -> Result<Option<String>, &'static str> {
    let n = raw.trim();
    if n.is_empty() {
        return Ok(None);
    }
    if n.chars().count() > NAME_MAX_CHARS {
        return Err("too_long");
    }
    if n.chars().any(char::is_control) {
        return Err("control_character");
    }
    Ok(Some(n.to_owned()))
}

// ─── The mailbox's host side ─────────────────────────────────────────────────

/// Sealed envelopes edge delivered to this node, kept until a room verb
/// reads them (an answer is acted on with the room's own key, an invitation
/// is shown to the person). In memory: an envelope's sender re-sends while
/// it lives.
#[derive(Default)]
pub struct Inbox {
    held: Mutex<Vec<([u8; 32], Vec<u8>)>>,
    outcomes: Mutex<BTreeMap<[u8; 16], String>>,
    /// Envelopes edge keeps because nothing answers for their recipient yet: they
    /// leave the moment a link or a mail node does.
    waiting: Mutex<BTreeSet<[u8; 16]>>,
    /// 0.6 rev 7: every delivered envelope is also offered to the call
    /// ringer, which opens only a ring (`CEG-room-wrap/2`, a map with no `dek`).
    ring_sink: Mutex<Option<tokio::sync::mpsc::UnboundedSender<([u8; 32], Vec<u8>)>>>,
    /// 0.6 rev 11: woken on every delivery, so the mail loop
    /// ([`crate::room_mail`]) reads an envelope as it arrives. A delivery
    /// while no pass waits leaves one permit: the next wait returns at once.
    arrived: tokio::sync::Notify,
    /// 0.6.5: the nodes this node hands envelopes to carry and hold (CC
    /// 5.4.6: a serve seat; the canonical group by default). Edge asks
    /// [`MailHost::is_forwarder`] once, when a link is attributed.
    forwarders: Mutex<BTreeSet<String>>,
    /// 0.7.7: told on every outcome, so a connect request reads what became of
    /// its invitation as edge says it.
    settled: tokio::sync::Notify,
}

impl Inbox {
    /// An empty inbox.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Name the nodes that carry and hold this node's sealed envelopes: a
    /// request, an acceptance or an invitation for a person this node holds
    /// no link to goes to one of them. Set before the mesh starts.
    pub fn set_forwarders(&self, keys: impl IntoIterator<Item = String>) {
        let mut g = self.forwarders.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        g.clear();
        g.extend(keys);
    }

    /// Resolves when an envelope was delivered since the last wait
    /// (edge's `MailHost::deliver`, the arrival event).
    pub async fn arrived(&self) {
        self.arrived.notified().await;
    }

    /// Resolves when edge said what became of an envelope since the last wait.
    pub(crate) async fn settled(&self) {
        self.settled.notified().await;
    }

    /// Whether mail arrived that no pass has read yet.
    pub(crate) fn has_unread(&self) -> bool {
        !self.held.lock().unwrap_or_else(std::sync::PoisonError::into_inner).is_empty()
    }

    /// The nodes named by [`Self::set_forwarders`].
    pub(crate) fn forwarder_nodes(&self) -> Vec<String> {
        self.forwarders.lock().unwrap_or_else(std::sync::PoisonError::into_inner).iter().cloned().collect()
    }

    fn take(&self) -> Vec<([u8; 32], Vec<u8>)> {
        std::mem::take(&mut *self.held.lock().unwrap_or_else(std::sync::PoisonError::into_inner))
    }

    /// What became of an envelope this node sent (`delivered`, `held`,
    /// `expired`, `no_route`, `invalid`).
    #[must_use]
    pub fn outcome(&self, id: &[u8; 16]) -> Option<String> {
        self.outcomes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(id)
            .cloned()
    }
}

impl Inbox {
    /// Whether edge keeps `id` until something answers for its recipient.
    pub(crate) fn waits_for_a_link(&self, id: &[u8; 16]) -> bool {
        self.waiting.lock().unwrap_or_else(std::sync::PoisonError::into_inner).contains(id)
    }

    /// What became of `id`, which went again under another id.
    fn it_was(&self, id: [u8; 16], outcome: &str) {
        self.outcomes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(id, outcome.to_owned());
        self.settled.notify_one();
    }

    /// Forget what became of `id`: it is being sent again.
    fn forget_outcome(&self, id: &[u8; 16]) {
        self.outcomes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(id);
    }
}

impl MailHost for Inbox {
    fn deliver(&self, _id: [u8; 16], recipient: [u8; 32], bytes: Arc<[u8]>) {
        tracing::info!(recipient = %hex::encode(&recipient[..6]), len = bytes.len(), "rooms: sealed envelope delivered");
        if let Some(tx) = self
            .ring_sink
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
        {
            let _ = tx.send((recipient, bytes.to_vec()));
        }
        self.held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((recipient, bytes.to_vec()));
        self.arrived.notify_one();
    }

    fn outcome(&self, id: [u8; 16], outcome: SendOutcome) {
        let o = match outcome {
            SendOutcome::Delivered => "delivered",
            SendOutcome::Held => "held",
            SendOutcome::Expired => "expired",
            SendOutcome::NoRoute => "no_route",
            // The receiving node's budget for this link is spent (edge 47.5;
            // an older peer still reads as `no_route`).
            SendOutcome::RateLimited => ENVELOPE_RATE_LIMITED,
            // Edge refused the send itself (empty, over `MAX_SEALED_LEN`, or a
            // lifetime out of range): sending it again unchanged gets the same.
            SendOutcome::Invalid => ENVELOPE_INVALID,
            // Edge 47.6: NOT FINAL. No link answers for the recipient yet, so
            // edge keeps the envelope and sends it when one appears; a final
            // outcome follows, at the latest when its life ends. No outcome
            // is recorded: every reader takes "no outcome yet" as still under
            // way (`call_ring::word_again`, the outbox pass), so a ring or a
            // word is not sent a second time beside the one that waits. That
            // it waits is kept beside them, for who asks why nothing came yet.
            SendOutcome::Waiting => {
                tracing::info!(envelope = %hex::encode(id), "rooms: sealed envelope waits for a link (not final)");
                self.waiting.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(id);
                self.settled.notify_one();
                return;
            }
        };
        self.waiting.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(&id);
        if outcome == SendOutcome::Invalid {
            tracing::warn!(envelope = %hex::encode(id), outcome = o, "rooms: edge refused the sealed envelope as invalid");
        } else {
            tracing::info!(envelope = %hex::encode(id), outcome = o, "rooms: sealed envelope outcome");
        }
        self.outcomes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(id, o.to_owned());
        self.settled.notify_one();
    }

    fn count(&self, _token: &'static str) {}

    fn is_forwarder(&self, peer: &PeerRef) -> bool {
        self.forwarders
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&*peer.0)
    }

    fn is_carrier(&self, _peer: &PeerRef) -> bool {
        false
    }
}

/// What one mail pass found ([`RoomsHost::mail_pass`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MailPass {
    /// Envelopes read this pass.
    pub read: usize,
    /// Binding claims heard and not yet opened (unchallenged or challenged),
    /// and mail the other side refused for its rate.
    pub waiting: usize,
}

/// An invitation held for the person.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Invitation {
    /// The room.
    pub room: String,
    /// Its name, as the founding states it.
    pub name: Option<String>,
    /// Private or public.
    pub private: bool,
    /// The inviting voice (a room key in a private room, a person in a
    /// public one).
    pub inviter: String,
    inviter_kem: String,
    /// The founding statement, hex.
    founding: String,
    /// The inviter's `membership:proposal:v1` row id, hex: what the
    /// acceptance answers.
    pub proposal_row: String,
    /// When it arrived, ms.
    pub received_at_ms: u64,
    /// A two-person chat (POST /v1/chat): the person who opened it.
    #[serde(default)]
    pub pair_with: Option<String>,
    /// The person it says it is from (sent from 0.7.7). See
    /// `RoomsHost::inviter_proven`.
    #[serde(default)]
    pub inviter_person: Option<String>,
    /// What the sealed invitation claims about its inviter, read when it was
    /// opened (CC 3.4 rc24, CIRISServer#1023): its person
    /// (`inviter_person`), the person of a chat of two, the inviting voice,
    /// the node its in-room binding names. Proven or not: "A claim is enough
    /// to refuse". Empty on an invitation held before 0.7.7
    /// ([`RoomsHost::invitation_claims`] reads its stored fields then).
    #[serde(default)]
    pub claims: Vec<String>,
}

impl Invitation {
    /// The founding statement it carries, hex.
    pub(crate) fn founding_hex(&self) -> &str {
        &self.founding
    }
}

/// What a sealed invitation `v` claims about its inviter (CC 3.4 rc24): the
/// inviter's person (`inviter_person`, sent from 0.7.7), the person of a chat
/// of two (`pair_with`), the inviting voice (a person in a public room), and
/// the node each in-room owner binding it carries names (whose owner
/// persist's `refused_at` reads). An old sender's invitation carries fewer of
/// these, and one that carries none is taken.
fn invitation_claims_of(v: &Value) -> Vec<String> {
    let mut out: Vec<String> = ["inviter_person", "pair_with", "inviter"]
        .iter()
        .filter_map(|k| text_of(v, k))
        .filter(|c| !c.is_empty())
        .collect();
    if let Some(Value::Array(ob)) = v.get_text("inviter_binding") {
        out.extend(
            ob.iter()
                .filter_map(Value::as_bytes)
                .filter_map(|st| crate::room_binding::in_room_binding_of(st).map(|(_, node, _)| node)),
        );
    }
    out.sort();
    out.dedup();
    out
}

#[cfg(test)]
mod invitation_claims_tests {
    use super::{invitation_claims_of, map, t};

    /// An invitation from 0.7.7 claims its inviter's person, and a chat of
    /// two its person too (CC 3.4 rc24); the inviting voice is read as well.
    #[test]
    fn an_invitation_claims_its_person() {
        let v = map(vec![
            ("t", t("invite")),
            ("room", t("room-1")),
            ("inviter", t("urn:room-key")),
            ("inviter_person", t("urn:bob")),
            ("pair_with", t("urn:bob")),
        ]);
        assert_eq!(invitation_claims_of(&v), vec!["urn:bob".to_owned(), "urn:room-key".to_owned()]);
    }

    /// An old sender's invitation that names no inviter claims nothing, and
    /// the gate then takes it ("while no binding or claim is held the answer
    /// is take").
    #[test]
    fn an_old_invitation_with_no_claim_claims_nothing() {
        let v = map(vec![("t", t("invite")), ("room", t("room-1")), ("inviter", t(""))]);
        assert!(invitation_claims_of(&v).is_empty());
    }
}

/// A proposal this node made (kept to check the acceptance that answers it).
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct Proposed {
    room: String,
    invitee: String,
    expires_at_ms: u64,
}

impl Proposed {
    /// The member list changed after it was signed (`changed_ms`: when it last
    /// did): in a room of two somebody came by it, though its row reads as open
    /// until it expires ([`pair`]).
    fn was_used(&self, changed_ms: Option<u64>) -> bool {
        let signed_ms = self.expires_at_ms.saturating_sub(PROPOSAL_TTL_MS);
        changed_ms.is_some_and(|at| at >= signed_ms)
    }
}

/// **One dial to a node at a time.** An add starts two (the add's own, and the
/// search for the contact's key). Edge gives each its own connection to the
/// address in the code and keeps the later one only; the earlier one closes under
/// the link just opened, and nothing passed between the two nodes for 12 s.
#[derive(Default)]
struct DialTurn(tokio::sync::Mutex<Option<(std::time::Instant, Result<(), String>)>>);

impl DialTurn {
    /// Dial, or take the outcome of the dial that was under way when this was
    /// asked for. The second value: this call dialled.
    async fn dial(
        &self,
        wait: std::time::Duration,
        dial: impl std::future::Future<Output = Result<(), String>>,
    ) -> (Result<(), String>, bool) {
        let asked = std::time::Instant::now();
        let Ok(mut last) = tokio::time::timeout(wait, self.0.lock()).await else {
            return (Err("another dial to it is still under way".to_owned()), false);
        };
        // A caller who goes away mid-dial leaves no outcome: the next one dials.
        if let Some((_, out)) = last.as_ref().filter(|(ended, _)| *ended >= asked) {
            return (out.clone(), false);
        }
        let out = dial.await;
        *last = Some((std::time::Instant::now(), out.clone()));
        (out, true)
    }
}

#[cfg(test)]
mod dial_turn_tests {
    use super::DialTurn;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::Duration;

    /// Two who ask at once share one dial and its outcome; a later one dials
    /// anew, and so does one whose predecessor went away in the middle.
    #[tokio::test]
    async fn two_at_once_share_one_dial() {
        let (turn, dials) = (DialTurn::default(), AtomicU32::new(0));
        let once = |says: Result<(), String>| {
            let dials = &dials;
            async move {
                dials.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(50)).await;
                says
            }
        };
        let long = Duration::from_secs(20);
        let (a, b) = tokio::join!(turn.dial(long, once(Ok(()))), turn.dial(long, once(Err("a second dial".into()))));
        assert_eq!((a, b), ((Ok(()), true), (Ok(()), false)));
        assert_eq!(dials.load(Ordering::SeqCst), 1);

        assert_eq!(turn.dial(long, once(Err("no way".into()))).await, (Err("no way".into()), true));
        let gone = tokio::time::timeout(Duration::from_millis(10), turn.dial(long, once(Ok(())))).await;
        assert!(gone.is_err());
        assert_eq!(turn.dial(long, once(Ok(()))).await, (Ok(()), true));
        assert_eq!(dials.load(Ordering::SeqCst), 4);

        let (_, late) = tokio::join!(turn.dial(long, once(Ok(()))), turn.dial(Duration::from_millis(5), once(Ok(()))));
        assert!(late.0.is_err() && !late.1, "it waits no longer than it was told to: {late:?}");
    }
}

// ─── The host ───────────────────────────────────────────────────────────────

/// Everything the room verbs need: the engine, the running mesh (its room
/// keys and mailbox), the inbox and the sealed voices.
#[derive(Clone)]
pub struct RoomsHost {
    /// The engine.
    pub engine: Arc<Engine>,
    mesh: Option<Arc<crate::mesh_runtime::MeshRuntime>>,
    inbox: Arc<Inbox>,
    data_dir: std::path::PathBuf,
    voices: Arc<tokio::sync::OnceCell<Voices>>,
    recipients: Arc<Mutex<BTreeSet<[u8; 32]>>>,
    notes: Arc<Mutex<Vec<String>>>,
    calls: Arc<std::sync::OnceLock<Arc<crate::call_routes::Calls>>>,
    bindings: Arc<crate::room_binding::OpenedBindings>,
    /// Envelope ids this PROCESS handed to edge. An outbox entry not in it
    /// was sent by an earlier process: edge no longer knows it.
    handed: Arc<Mutex<BTreeSet<[u8; 16]>>>,
    /// Outbox envelopes a node refused for its rate, and when that was first
    /// read, and how often it was: each waits [`rate_limited_wait`] before it is
    /// handed over again.
    rate_waits: Arc<Mutex<BTreeMap<[u8; 16], (std::time::Instant, u32)>>>,
    /// Room-key ids this node claimed at the mailbox while the key was not
    /// seated yet. When the key is seated the claim is made again
    /// ([`Self::answer_for`]).
    claimed_unseated: Arc<Mutex<BTreeSet<[u8; 32]>>>,
    /// The display names kept here ([`Names`]).
    names: Arc<Mutex<Names>>,
    names_loaded: Arc<tokio::sync::OnceCell<()>>,
    /// Rooms whose `chat:name:v1` rows are to be read (`names_owed`): on
    /// their passes (a row whose key or author is not known yet is read
    /// again), or waiting for a row. Until 0.7.8 a room was dropped after
    /// its passes.
    names_pending: Arc<Mutex<names_owed::NamesOwed>>,
    /// The loop that reads them between two mail passes (0.7.9).
    names_look: Arc<names_owed::NamesLook>,
    /// Rows of rooms that are here without their text (`texts_owed`).
    texts_owed: Arc<texts_owed::Texts>,
    /// The owner's own name is to be written into rooms that lack it.
    names_dirty: Arc<std::sync::atomic::AtomicBool>,
    /// The notification settings read so far.
    notify: Arc<notify::Kept>,
    /// Who hears of what comes in.
    teller: Arc<notify::Teller>,
    /// Being woken: what the gateways and the others were told.
    waking: Arc<wake::Waking>,
    /// What came in, for what a push spoke of (`waiting`).
    arrived: Arc<waiting::Arrived>,
    /// Since when the person's first device is waited for, by room (`own_name`).
    first_waited_for: Arc<std::sync::Mutex<BTreeMap<String, std::time::Instant>>>,
    /// Who addressed a binding to the person of this device.
    asked: Arc<tokio::sync::Mutex<BTreeMap<String, asked::Index>>>,
    /// Whether a public room may be founded, invited into or joined here:
    /// `false` on every node ([`Self::public_rooms_for_tests`]).
    public_rooms: Arc<std::sync::atomic::AtomicBool>,
    /// Told when this node's key in a room is read as seated (a room
    /// founded, an invitation concluded, a further key placed): the
    /// person's other nodes are then told to take their own key in it
    /// (CIRISServer#976).
    rooms_changed: Arc<tokio::sync::Notify>,
    /// When another device of this person last named their rooms to this one
    /// (ms), in this run of the program: `pair::RoomsHost::catching_up_with`.
    own_named_ms: Arc<std::sync::atomic::AtomicU64>,
    /// Since when this device has been up (ms). A return from the background
    /// counts too (`node_lifecycle::back_since_ms`).
    up_since_ms: u64,
    /// (room, room key) → the person, where the rows held here say so and no
    /// binding was exchanged (`pair::RoomsHost::know_the_people_in`).
    held_people: Arc<Mutex<BTreeMap<(String, String), String>>>,
    /// The person's other devices are to be asked for their rooms now.
    ask_own_devices: Arc<tokio::sync::Notify>,
    /// A contact came to this device from another one of the person's
    /// ([`Self::contact_came`]).
    contact_came: Arc<tokio::sync::Notify>,
    /// The last of edge's file waits a pull of each row was parked on (a
    /// repeat pull of a parked row joins it and is told nothing new).
    parked_on: Arc<Mutex<BTreeMap<RowId, Option<&'static str>>>>,
    /// One mail pass at a time (0.6 rev 11): the background loop and a
    /// route's read would otherwise both challenge one claim, and the second
    /// challenge's secret would replace the first's.
    mail_lock: Arc<tokio::sync::Mutex<()>>,
    /// Whether the admitted-row hook ran its start-up membership step.
    admitted_primed: Arc<std::sync::atomic::AtomicBool>,
    /// Rooms a key grant was admitted for whose seat lane could not present
    /// the room yet: retried on the next pass.
    grants_waiting: Arc<std::sync::Mutex<BTreeSet<String>>>,
    /// This node's last word on each stored object of a private room's file
    /// (room key, object) → holds it ([`RoomsHost::sign_owed_receipts`]
    /// reads it from the store, every receipt signed here notes it).
    receipts_said: ReceiptsSaid,
    /// Objects this node said it holds and did not find, and since when
    /// ([`RoomsHost::sign_owed_receipts`]).
    receipts_missing: Arc<std::sync::Mutex<BTreeMap<[u8; 32], std::time::Instant>>>,
    /// A file was withdrawn: what this node said about it is due again.
    file_withdrawn: Arc<tokio::sync::Notify>,
    /// What edge was told of this device's seats ([`group_seats`]).
    group_seats: Arc<group_seats::GroupSeats>,
    /// The connect requests of this node (`crate::connect_requests`).
    pub(crate) connect: Arc<crate::connect_requests::Board>,
    /// Each room as last read, kept while no statement of the store changes
    /// ([`Self::view`]).
    views: Arc<crate::shared_read::KeptReadings<Option<RoomView>>>,
    /// Who holds which duty in a room, kept the same way ([`moderators`]).
    duties: Arc<crate::shared_read::KeptReadings<moderators::Duties>>,
    /// Which content row is of which room ([`content`]).
    content: Arc<content::Content>,
    /// The rows of the rooms last read, with their words ([`opened`]).
    opened: Arc<opened::Opened>,
    /// The key each grant row brought that was installed here.
    grants_in: Arc<Mutex<BTreeMap<RowId, KeyName>>>,
    /// What a mail pass need not do twice ([`carried`]).
    carried: Arc<carried::Carried>,
    /// In which rooms nobody is without a key ([`reached`]).
    reached: Arc<reached::Reached>,
    /// Since when a look at the reach of every room key is owed
    /// ([`strangers::look`]).
    reach_owed: Arc<Mutex<Option<std::time::Instant>>>,
    /// The rooms whose held grants were installed, by the state of the store
    /// they were read in ([`Self::install_grants`]).
    installed: Arc<crate::shared_read::KeptReadings<()>>,
    /// Whether the person's device occurrence stands as it should, by the
    /// state of the store it was read in ([`Self::ensure_device_occurrence`]).
    device_placed: Arc<crate::shared_read::KeptReadings<bool>>,
    /// When this device's second key was last looked at ([`one_key`]).
    second_key_at: Arc<Mutex<Option<std::time::Instant>>>,
    /// The dials by code, by node ([`DialTurn`]).
    dials: Arc<Mutex<BTreeMap<String, Arc<DialTurn>>>>,
    /// The contacts that could not be reached ([`redial`]).
    redials: Arc<Mutex<redial::Redials>>,
    /// The addresses told to linked devices ([`addresses`]).
    addresses_told: Arc<Mutex<addresses::Told>>,
    addresses_telling: Arc<std::sync::atomic::AtomicBool>,
    /// One yes to a room's invitation at a time, by room ([`Self::answer_as`]).
    yeses: Arc<Mutex<BTreeMap<String, Arc<tokio::sync::Mutex<()>>>>>,
}

/// What [`RoomsHost::sign_owed_receipts`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OwedReceipts {
    /// Receipts signed.
    pub signed: usize,
    /// Files (`here`) and objects (`none`) whose receipt could not be signed.
    pub failed: usize,
    /// Objects said to be held and not found, not yet given up.
    pub missing: usize,
}

/// How long an object this node said it holds may be missing before it says
/// `none`. Persist reads a node's own `none` for a file as dropped on purpose
/// and edge then never fetches it again by itself, so edge gets this long to
/// bring back what was lost and not withdrawn.
pub const RECEIPT_MISSING_FOR: std::time::Duration = std::time::Duration::from_secs(3600);

/// [`RoomsHost::receipts_said`].
type ReceiptsSaid = Arc<std::sync::Mutex<BTreeMap<(Digest32, [u8; 32]), Said>>>;

/// One entry of [`ReceiptsSaid`].
#[derive(Clone, Copy)]
struct Said {
    /// Whether this node last said it holds the object.
    here: bool,
    /// The file the object belongs to, once known (a receipt does not name it,
    /// and a cut takes the manifest that does).
    file: Option<RowId>,
}

/// The stored object a receipt names (`evidence_refs`: one `hash-digest`,
/// `[alg, 32 bytes]`).
fn receipted_object(payload: &Value) -> Option<[u8; 32]> {
    let Some(Value::Array(refs)) = payload.get_text("evidence_refs") else { return None };
    let Some(Value::Array(digest)) = refs.first() else { return None };
    digest.get(1).and_then(Value::as_bytes)?.try_into().ok()
}

/// The room a file row names, in clear also in a private room (persist's
/// `content_row` members; [`RoomsHost::held_in`] reads the same one). Read as
/// `group` until 12-16, which no file row carries: a file edge fetched before
/// the app opened it was never receipted, so its sender saw no delivery and
/// nobody could fetch it from this node.
fn file_row_room(payload: &Value) -> Option<String> {
    text_of(payload, "community_id").or_else(|| text_of(payload, "family_id"))
}

/// What this device said of an object it holds or held
/// ([`RoomsHost::own_receipt_of`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct OwnWord {
    /// It holds the bytes.
    pub here: bool,
    /// Their size, in a `here`.
    pub size: Option<u64>,
    /// When it said so (POSIX ms).
    pub at_ms: u64,
    /// The receipt.
    pub row: RowId,
}

/// What a node holds in a room, for a person's device following the
/// person's rooms ([`RoomsHost::device_room_key`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceRoomKey {
    /// No key of this node in the room.
    None,
    /// A further key of the person's voice, minted and not yet concluded.
    Pending,
    /// A key that stands (a first key, or a concluded further key).
    Held,
}

/// The `cohort_subkind` of a room of two (CC 3.2, 2026-12-23).
pub const PAIR_SUBKIND: &str = "pair";

/// `draft`, a founding row, with `cohort_subkind: pair` among its members.
/// The group id does not cover it (it is made from the founders' keys, the
/// instant and the nonce).
fn states_a_pair(pen: &Pen, group: &str, draft: &Draft) -> Result<Draft, String> {
    let Value::Map(mut m) = cde::decode(&draft.payload).map_err(|e| e.to_string())? else {
        return Err("the founding row's payload is no map".into());
    };
    m.push((Value::Text("cohort_subkind".into()), Value::Text(PAIR_SUBKIND.into())));
    m.sort_by_key(|(k, _)| cde::encode(k));
    ciris_persist::federation::edition2::emit::draft_row(
        &pen.kid,
        &pen.iss,
        group,
        ciris_persist::federation::types::attestation_type::SCORES,
        "group:roster",
        &Value::Map(m),
    )
    .map_err(|e| e.to_string())
}

impl RoomsHost {
    /// **Whom a row speaks as** (persist 63.1): a room key in a private room
    /// names its voice roster's head (`vhead`); a key of a person's device
    /// list names that list's head (`Engine::mls_signer_voice`); a key in no
    /// roster (an agent) names none and speaks for no party. A list head that
    /// cannot be read is refused by name, never written as `Public`.
    async fn speaks_as(&self, w: &Writer, vhead: Option<&Digest32>) -> Result<SpeaksAs, Refusal> {
        if let Some(h) = vhead {
            return Ok(SpeaksAs::Private(*h));
        }
        let key = identity_ref(&w.pen.kid);
        match self.engine.mls_signer_voice(&key).await {
            Ok(Some(v)) => Ok(SpeaksAs::Roster(v)),
            Ok(None) => Ok(SpeaksAs::Public),
            Err(e) => Err(said(
                503,
                "chat.device_list_unreadable",
                "This device can't read your device list right now. Try again in a moment.",
                format!("mls_signer_voice({key}): {e}"),
            )),
        }
    }

    /// **What a counted row names under `refs.also.cites`** (persist 63.1,
    /// 63.3.1): what `ask::seats::counted_cites` answers over the SAME heads
    /// the row names, in every room: in a private room the voices'
    /// key list entries, so a second device's vote counts; in every room each
    /// concluded resignation of the room (CC 3.1.3.2: "A counted widening,
    /// removal or roster version names in `refs.also.cites` every resignation
    /// its signers hold"), so the member who left is out of the count
    /// (CIRISServer#1071). Asked before every counted widening, removal and
    /// proposal this node drafts.
    /// A read that fails is refused by name, never written as none (the
    /// vote would then silently not count). Rows of a member's key list
    /// that can't be read yet are left out and noted, and so is a resignation
    /// that stands on what the others are never given (persist 63.11.0): who
    /// left by it is counted on until a removal. The row may still be written.
    async fn counted_cites(&self, room: &RoomView, heads: &[Digest32]) -> Result<Vec<Digest32>, Refusal> {
        let unreadable = |diag: String| {
            said(
                503,
                "community.member_keys_unreadable",
                "This device can't read the other members' keys for this room right now, so nothing was changed. Try again in a moment.",
                diag,
            )
        };
        let Some(g) = seats::group_id32(&room.group) else {
            return Err(unreadable(format!("counted_cites: {} is no group id", room.group)));
        };
        let dir = self.engine.federation_directory();
        let heads: Vec<RowId> = heads.iter().copied().map(RowId).collect();
        let c = seats::counted_cites(dir.as_ref(), &g, &heads)
            .await
            .map_err(|e| unreadable(format!("counted_cites({}): {e}", room.group)))?;
        if !c.left_out.is_empty() {
            self.note(format!(
                "counted row in {}: {} row(s) of a member's keys or of somebody who left can't be read yet, or not by all, and are not cited (who left by one is counted on): {}",
                room.group,
                c.left_out.len(),
                c.left_out.iter().map(|r| row_hex(r)).collect::<Vec<_>>().join(", ")
            ));
        }
        Ok(c.cites.into_iter().map(|r| r.0).collect())
    }

    /// **What the member that `w` speaks as says of itself**, for the row by which
    /// it takes a place in a room (persist 63.11.0, CC 2.4.1.1): what it is there is
    /// read from what the row names, and by no word it says later. The records are
    /// those of the key that is seated; a further key that signs for it is none.
    async fn own_records(&self, w: &Writer) -> Result<Vec<Digest32>, Refusal> {
        let key = w.iss().to_owned();
        seats::own_first_records(self.engine.federation_directory().as_ref(), &key)
            .await
            .map_err(|e| store(format!("own_first_records({key}): {e}")))
    }

    /// **The open reports of `member` that are to go on** when they go (persist
    /// 63.11.0, CC 3.3.4): the row by which they go names them, or nobody is asked
    /// about them any more. Those the others could not read are not named, and one
    /// that cannot be read now holds up nobody's going.
    async fn reports_to_name(&self, group: &str, member: &str) -> Vec<Digest32> {
        let Some(g) = seats::group_id32(group) else { return Vec::new() };
        let dir = self.engine.federation_directory();
        let now = i64::try_from(now_ms()).unwrap_or(i64::MAX);
        match ciris_persist::ask::moderation::reports_to_name(dir.as_ref(), &g, &member.to_owned(), now).await {
            Ok(r) => {
                if !r.left_out.is_empty() {
                    self.note(format!("{} report(s) of {member} in {group} end with their going", r.left_out.len()));
                }
                r.cites.into_iter().map(|r| r.0).collect()
            }
            Err(e) => {
                self.note(format!("the reports of {member} in {group} do not read now and are not named: {e}"));
                Vec::new()
            }
        }
    }

    /// The newest messages and files of `member` in `group`, for the row that ends their
    /// stay: it holds these good, 64 at most. None where they do not read now.
    async fn wrote_here(&self, group: &str, member: &str) -> Vec<Digest32> {
        match self.engine.room_tips_of(group, &member.to_owned()).await {
            Ok(t) => t.to_name().into_iter().map(|r| r.0).collect(),
            Err(e) => {
                self.note(format!("what {member} wrote in {group} does not read now; the end of their stay names none of it: {e}"));
                Vec::new()
            }
        }
    }

    /// This device is in a call, or about to be.
    pub(crate) fn in_a_call(&self) -> bool {
        self.calls.get().is_some_and(|c| c.in_a_call())
    }

    /// The person's device key on this node, minted on first use. A key
    /// minted here is reported to persist at once, with every other device
    /// key kept ([`Self::report_device_keys`]).
    async fn device_key(&self, person: &str) -> Result<Arc<LocalSigner>, Refusal> {
        let (signer, minted) = self.voices().await?.device_minting(person).await.map_err(store)?;
        if minted {
            self.report_device_keys().await;
        }
        Ok(signer)
    }

    /// **Tell persist every device key this node keeps**
    /// (`Engine::set_local_device_keys`; persist 63.1). Called at every start
    /// before the first withdrawal is handled, and after a device key is
    /// minted. A node with no person's device (a canonical, a relay, a home
    /// server nobody signed in on) tells the EMPTY set: until it is told,
    /// persist keeps every withdrawn copy of an author. The call runs the
    /// withdrawal sweep; what it settled is logged.
    pub async fn report_device_keys(&self) {
        let keys = match self.voices().await {
            Ok(v) => match v.device_keys().await {
                Ok(k) => k,
                Err(e) => {
                    tracing::warn!(error = %format!("{e:#}"), "device keys: the kept keys could not be read; persist is not told");
                    return;
                }
            },
            Err(r) => {
                tracing::warn!(refusal = ?r, "device keys: the voices store did not open; persist is not told");
                return;
            }
        };
        // One call covers every engine over this store: a split node engine
        // shares the reported set with the engine it was split from.
        *own_keys_cell().lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(keys.iter().cloned().collect());
        match self.engine.set_local_device_keys(keys.clone()).await {
            Ok(w) => log_withdrawal_sweep("device keys told", keys.len(), &w),
            Err(err) => tracing::warn!(error = %err, keys = keys.len(), "device keys: told, but the withdrawal sweep failed"),
        }
    }

    /// The daily withdrawal sweep (`Engine::withdrawal_sweep`; persist 63.1).
    pub async fn withdrawal_sweep(&self) {
        match self.engine.withdrawal_sweep().await {
            Ok(w) => log_withdrawal_sweep("daily withdrawal sweep", usize::MAX, &w),
            Err(err) => tracing::warn!(error = %err, "daily withdrawal sweep failed"),
        }
    }

    /// Withdrawn rows whose copy here waits for the person's answer
    /// (`Engine::own_copies_waiting`). No route yet: the app's words wait.
    ///
    /// # Errors
    /// A store read failure.
    pub async fn own_copies_waiting(&self) -> Result<Vec<ciris_persist::engine::OwnCopyWaiting>, Refusal> {
        self.engine.own_copies_waiting().await.map_err(store)
    }

    /// The person's answer for exactly the `rows` they saw
    /// (`Engine::own_copy_answer`): keep or delete this device's copy.
    ///
    /// # Errors
    /// A store failure.
    pub async fn own_copy_answer(
        &self,
        rows: &[RowId],
        keep: bool,
    ) -> Result<ciris_persist::engine::OwnCopyAnswered, Refusal> {
        use ciris_persist::ask::own_copy::Answer;
        let answer = if keep { Answer::Keep } else { Answer::Delete };
        self.engine.own_copy_answer(rows, answer).await.map_err(store)
    }

    /// Would this device's copy of each row stay if its author withdrew it
    /// now (`Engine::own_copy_after_withdrawal_many`)? Read-only.
    ///
    /// # Errors
    /// A store read failure.
    pub async fn own_copy_after_withdrawal(
        &self,
        rows: &[RowId],
    ) -> Result<Vec<(RowId, ciris_persist::engine::OwnCopyReading)>, Refusal> {
        self.engine.own_copy_after_withdrawal_many(rows).await.map_err(store)
    }

    /// This node's calls (0.6 rev 7), made on first use.
    #[must_use]
    /// When the membership proposal `proposal_row` (hex) closes, read from
    /// the held row's own `expires_at`. `None`: the row is not held here.
    pub async fn proposal_expiry_ms(&self, proposal_row: &str) -> Option<u64> {
        let id = hex::decode(proposal_row).ok().and_then(|v| <[u8; 32]>::try_from(v).ok()).map(RowId)?;
        let st = first_statement(&self.engine, &id).await.ok().flatten()?;
        let row = rows::decode_statement(&st).ok()?;
        row.payload.get_text("expires_at").and_then(Value::as_u64)
    }

    /// Keep the code each of `nodes` was added by.
    ///
    /// # Errors
    /// The sealed store.
    /// Record that `person` removed (or, `removed` false, added again) each of
    /// `contacts` on this node, with the instant of the removal: GET
    /// /v1/contacts adopts a removed contact back from the person's rows only
    /// through a binding stated after it (CC 2.6.8, CIRISServer#956).
    ///
    /// # Errors
    /// The sealed store.
    pub async fn set_contacts_removed(&self, person: &str, contacts: &[String], removed: bool) -> Result<(), Refusal> {
        let voices = self.voices().await?;
        for c in contacts {
            voices.set_contact_removed(person, c, removed).await.map_err(store)?;
            // A removed contact is no longer accepted here, and its rows are
            // written again if it is added again (CIRISServer#956).
            if removed {
                voices.set_contact_accepted(person, c, None).await.map_err(store)?;
                voices.clear_addressed_to(person, c).await.map_err(store)?;
                // 0.7.8: and how it came is forgotten. Added again, it is a
                // new contact with its own way.
                voices.drop_contact_source(person, c).await.map_err(store)?;
                let _ = crate::connect_requests::stop(self, person, c, crate::connect_requests::reason::CONTACT_REMOVED).await;
            }
        }
        Ok(())
    }

    /// **`person` accepted each of `contacts` on this device, now**: the add
    /// of the contact here (`POST /v1/contacts`, which also answers a
    /// contact's request) or its adoption from the person's own rows. Kept
    /// in the sealed store and set anew on each acceptance.
    ///
    /// This is the instant the catch-up hands persist's `owed_by` as "when
    /// this contact was accepted" (CIRISServer#1020, #1086). Persist compares
    /// it with the instant an end of one of the person's bindings to the
    /// contact was stated: an end stated after the latest acceptance on this
    /// device stands, an acceptance after the end calls for the binding
    /// again. So it must be the latest acceptance here, and it must not move
    /// unless the person accepts again. The dial hint's `recorded_at_ms`
    /// cannot serve: it is when the hint record was last written, and edge
    /// writes it again at every dial by the code, about once a minute while
    /// the contact has no link.
    ///
    /// # Errors
    /// The sealed store.
    pub async fn note_contacts_accepted(&self, person: &str, contacts: &[String]) -> Result<(), Refusal> {
        let voices = self.voices().await?;
        let at = now_ms();
        for c in contacts {
            voices.set_contact_accepted(person, c, Some(at)).await.map_err(store)?;
        }
        Ok(())
    }

    /// **When `person` accepted `contact` on this device** (see
    /// [`Self::note_contacts_accepted`]). A contact held from before the
    /// record was kept (0.7.6 and earlier) has none: it is recorded ONCE,
    /// here, as `held_since_ms` (the hint's record time at this first read),
    /// and never moved again.
    ///
    /// # Errors
    /// The sealed store.
    pub async fn contact_accepted_at(&self, person: &str, contact: &str, held_since_ms: u64) -> Result<u64, Refusal> {
        let voices = self.voices().await?;
        if let Some(at) = voices.contact_accepted(person, contact).await.map_err(store)? {
            return Ok(at);
        }
        voices.set_contact_accepted(person, contact, Some(held_since_ms)).await.map_err(store)?;
        Ok(held_since_ms)
    }

    /// The contact requests `owner` ignored on this device, by the request's
    /// `grant_attestation_id`, with the requester (CIRISServer#1060).
    ///
    /// # Errors
    /// The sealed store.
    pub async fn contact_request_ignores(&self, owner: &str) -> Result<BTreeMap<String, String>, Refusal> {
        Ok(self
            .voices()
            .await?
            .contact_request_ignores(owner)
            .await
            .map_err(store)?
            .into_iter()
            .collect())
    }

    /// Ignore (`Some(requester)`) or un-ignore (`None`) the contact request
    /// `grant`. Kept on this device only and never signed or sent, so the
    /// requester learns nothing (as 0.5.237's local row, CIRISServer#820).
    ///
    /// # Errors
    /// The sealed store.
    pub async fn set_contact_request_ignored(&self, owner: &str, grant: &str, requester: Option<&str>) -> Result<(), Refusal> {
        self.voices()
            .await?
            .set_contact_request_ignored(owner, grant, requester)
            .await
            .map_err(store)
    }

    /// When `person` removed `contact` on this node, POSIX ms (`u64::MAX` for
    /// a mark kept before 0.7.7, which states no instant). `None`: not
    /// removed here.
    ///
    /// # Errors
    /// The sealed store.
    pub async fn contact_removed_at(&self, person: &str, contact: &str) -> Result<Option<u64>, Refusal> {
        self.voices().await?.contact_removed_at(person, contact).await.map_err(store)
    }

    /// Whether `person` removed `contact` on this node.
    ///
    /// # Errors
    /// The sealed store.
    pub async fn contact_removed(&self, person: &str, contact: &str) -> Result<bool, Refusal> {
        self.voices().await?.contact_removed(person, contact).await.map_err(store)
    }

    /// The code a contact's node was added by, when one is kept (a contact
    /// added by their fed ID has none).
    pub async fn contact_code_of(&self, node: &str) -> Option<String> {
        self.voices().await.ok()?.contact_code(node).await.ok().flatten()
    }

    pub async fn remember_contact_code(&self, nodes: &[String], code: &str) -> Result<(), Refusal> {
        let voices = self.voices().await?;
        for n in nodes {
            voices.put_contact_code(n, code).await.map_err(store)?;
            self.dial_anew(n);
        }
        Ok(())
    }

    /// **Dial the code `node` was added by**, when one is kept and no route
    /// to the node is in force. `None`: a route is in force, or no code is
    /// kept, or there is no mesh. `Some(Ok)`: a link was opened.
    /// **The people who addressed an owner binding to `owner`** (CC 5.4.6, CC
    /// 2.6.8; 0.5.237's contact requests on the 0.6 rows): each LIVE
    /// `ownership:*` binding whose `for_key_id` is `owner`, authored by
    /// another person, as `(requester, the node it binds, row id hex,
    /// asserted_at ms)`. One entry per requester (the newest). Candidates are
    /// read from persist's addressed index (`edition2_rows_addressed_to`),
    /// never a scan; liveness is persist's: a binding counts only while
    /// `ask::person::contacts_of(requester)` lists it addressed to `owner`.
    ///
    /// Until round 4 of 0.7.7 every addressed row was listed as written: a
    /// binding the requester had withdrawn (CC 2.6.7: removing a contact) went
    /// on listing them as a request and as `mutual`, and the withdrawal row
    /// itself (same family, carrying the same `for_key_id`) was listed too.
    /// A binding leaves the list only where persist does not read it as live
    /// AND a row that ends it is held here. `contacts_of` leaves out a node
    /// whose rows are not all held (a wait, with no error), so "not live" by
    /// itself would hide a request whose rows are still on their way.
    ///
    /// # Errors
    /// The store's.
    pub async fn inbound_contact_bindings(&self, owner: &str) -> Result<Vec<(String, String, String, u64)>, Refusal> {
        let asked = self.asked(owner).await?;
        Ok(asked.iter().map(|a| (a.who.to_string(), a.node.to_string(), a.row(), a.at_ms)).collect())
    }

    /// Name one node to edge as needed. `Some(false)`: no usable route is held
    /// yet. `None`: edge did not take it.
    async fn want_node(&self, mesh: &crate::mesh_runtime::MeshRuntime, node: &str, site: &'static str) -> Option<bool> {
        match mesh.want_peer(node).await {
            Ok(true) => {
                // Said once per peer at info: when it was first wanted.
                if crate::mesh_runtime::first_want(node) {
                    tracing::info!(site, node = %node, "mesh: a peer this node needs is named to edge (it is dialled, through a relay if need be)");
                }
                Some(true)
            }
            Ok(false) => Some(false),
            Err(e) => {
                tracing::debug!(site, node = %node, error = %e, "mesh: a needed peer was not named to edge");
                None
            }
        }
    }

    /// The node of one member of `room`, named to edge as soon as it is known
    /// and not on the next pass of [`Self::want_needed_peers`]. Only a member
    /// of today: the rows of somebody who has left name their node as well.
    pub(super) async fn want_member_node(&self, room: &str, voice: &str, node: &str) {
        if crate::node_key::wire_identity() == Some(node) {
            return;
        }
        let member = matches!(self.view(room).await, Ok(Some(r)) if r.roster.iter().any(|v| v == voice));
        if let (true, Some(mesh)) = (member, self.mesh()) {
            let _ = self.want_node(&mesh, node, "names").await;
        }
    }

    /// **Every node this one needs a link to is named to edge** (edge 47.1.3:
    /// a node heard only through a relay is no longer dialled on its
    /// announce): each contact's node, each other node of the people this node
    /// serves, and each member's node of every room this node holds a voice
    /// in. Cheap for a peer already wanted or linked; one with no route held
    /// yet is asked again on the next pass. Answers `(named, wanted now)`.
    pub async fn want_needed_peers(&self, site: &'static str) -> (usize, usize) {
        let Some(mesh) = self.mesh() else { return (0, 0) };
        let dir = self.engine.federation_directory();
        let me = crate::node_key::wire_identity().map(str::to_owned).unwrap_or_default();
        let mut nodes: BTreeSet<String> = BTreeSet::new();
        if let Ok(hints) = ciris_persist::federation::edition2::contact::list_dial_hints(dir.as_ref()).await {
            nodes.extend(hints.into_iter().map(|h| h.node));
        }
        let mut people: BTreeSet<String> = BTreeSet::new();
        if let Ok(voices) = self.voices().await {
            for v in voices.all().await.unwrap_or_default() {
                if !v.person.is_empty() {
                    people.insert(v.person.clone());
                }
                if !v.group.is_empty() {
                    // By who writes in the room, never by a walk over every
                    // owner binding held: those are mostly strangers' (3,200 on
                    // a person's phone), and this runs for every room at the
                    // start, at every redial and after every mail. A room that
                    // does not read yet is looked for in all of them: it may
                    // wait for the very rows one of its members would bring.
                    let at = match self.view(&v.group).await {
                        Ok(Some(room)) => {
                            let mut by: BTreeSet<String> = room.roster.into_iter().collect();
                            by.extend(self.bindings.noted_in(&v.group));
                            crate::room_binding::nodes_in_room_by(&self.engine, &v.group, &by).await
                        }
                        _ => crate::room_binding::nodes_in_room(&self.engine, &v.group).await,
                    };
                    nodes.extend(at.into_iter().map(|i| i.node));
                }
            }
        }
        if let Ok(Some(owner)) = crate::auth::ownership::node_owner(&self.engine, &me).await {
            people.insert(owner);
        }
        for p in people {
            if let Ok(owned) = crate::auth::ownership::nodes_owned_by(dir.as_ref(), &p).await {
                nodes.extend(owned);
            }
        }
        nodes.remove(&me);
        let (named, mut wanted) = (nodes.len(), 0);
        let mut no_route: Vec<String> = Vec::new();
        for n in nodes {
            match self.want_node(&mesh, &n, site).await {
                Some(true) => wanted += 1,
                Some(false) => no_route.push(n),
                None => {}
            }
        }
        crate::mesh_runtime::count_want(wanted, no_route.len());
        if named > 0 {
            tracing::debug!(site, named, wanted, no_route = ?no_route, "mesh: the peers this node needs (no_route: no usable route held yet, asked again on the next pass)");
        }
        (named, wanted)
    }

    /// **One `CONTACT mutual` line** the first time a person this owner added
    /// is found to have added the owner back (their addressed owner binding
    /// is held). `said` marks the accepting side, which writes `CONTACT
    /// accept` at the add and no second line.
    pub async fn note_mutual_contacts(&self, owner: &str) {
        let Ok(inbound) = self.inbound_contact_bindings(owner).await else { return };
        if inbound.is_empty() {
            return;
        }
        let dir = self.engine.federation_directory();
        let Ok(hints) = ciris_persist::federation::edition2::contact::list_dial_hints(dir.as_ref()).await else {
            return;
        };
        let mine: BTreeSet<String> = hints.into_iter().filter_map(|h| h.identity).collect();
        let Ok(voices) = self.voices().await else { return };
        for (who, node, ..) in inbound {
            if !mine.contains(&who) {
                continue;
            }
            let mark = format!("mutual_said/{owner}/{who}");
            if voices.flag(&mark).await.unwrap_or(true) {
                continue;
            }
            let _ = voices.set_flag(&mark).await;
            crate::contact_trace::contact(crate::contact_trace::MUTUAL, owner, &who, &format!("node={node}"));
        }
    }

    /// The accepting side's mark: its `CONTACT accept` line stands for the
    /// pair, so [`Self::note_mutual_contacts`] writes nothing more for it.
    pub async fn mark_mutual_said(&self, owner: &str, contact: &str) {
        if let Ok(voices) = self.voices().await {
            let _ = voices.set_flag(&format!("mutual_said/{owner}/{contact}")).await;
        }
    }

    /// What this node holds toward a contact's node, for the log: the route
    /// in force, whether a link is attributed, whether its code is kept.
    pub async fn contact_link_state(&self, node: &str) -> String {
        let Some(mesh) = self.mesh() else { return "no mesh".to_owned() };
        let route = match mesh.route_of(node).await {
            Ok(ciris_edge::store_port::RouteAnswer::Usable { .. }) => "usable".to_owned(),
            Ok(other) => format!("{other:?}").chars().take(60).collect(),
            Err(e) => format!("unread: {e}").chars().take(60).collect(),
        };
        let code = match self.voices().await {
            Ok(v) => v.contact_code(node).await.ok().flatten().is_some(),
            Err(_) => false,
        };
        format!("route={route} linked={} code_kept={code}", mesh.knows_peer(node))
    }

    pub async fn dial_contact(&self, node: &str, wait: std::time::Duration) -> Option<Result<(), String>> {
        let mesh = self.mesh()?;
        if matches!(mesh.route_of(node).await, Ok(ciris_edge::store_port::RouteAnswer::Usable { .. })) && mesh.knows_peer(node) {
            return None;
        }
        let code = self.voices().await.ok()?.contact_code(node).await.ok().flatten()?;
        let turn = Arc::clone(
            self.dials.lock().unwrap_or_else(std::sync::PoisonError::into_inner).entry(node.to_owned()).or_default(),
        );
        let (out, dialled) = turn.dial(wait, mesh.dial_contact_code(&code, wait)).await;
        if dialled {
            self.note(match &out {
                Ok(()) => format!("contact {node}: dialled by its code, a link is open"),
                Err(e) => format!("contact {node}: the dial by its code did not open a link: {e}"),
            });
        }
        Some(out)
    }

    /// **Keep and read back this node's opened bindings** (Client 12-06 /
    /// CIRISServer#925: after a restart the node no longer knew which node a
    /// room member's key runs on, so a call seated nobody but itself and
    /// edge refused the other side's media as "not on the roster"). Reads
    /// the kept state back once, then writes it whenever something was
    /// opened or noted since. Called by the room mail loop and before a call
    /// is joined.
    /// **Sign this node's receipt for a private room's file** (edge's
    /// `BlobEvent::ReceiptToSign`). A file's bytes move between two nodes
    /// only when each holds the other's signed receipt (`custody:ack:v1`). At
    /// a clear scope edge has the node key sign it; in a private room the
    /// signer is the room key this node keeps, which edge does not hold. With
    /// nobody answering the event, the holder never offered a private room's
    /// file and no other member's node could open it (Client 12-06).
    ///
    /// Edge names one stored object per event (`sha`): of a chunked file only
    /// that one is receipted. Signing the whole row for each event wrote 42
    /// receipts for a file of six chunks (harness 12-16).
    ///
    /// # Errors
    /// What stopped it, in words (logged by the caller).
    pub async fn sign_blob_receipt(&self, row: &RowId, sha: [u8; 32], here: bool) -> Result<usize, String> {
        let st = first_statement(&self.engine, row)
            .await
            .map_err(|r| r.to_string())?
            .ok_or_else(|| String::from("the file row is not held"))?;
        let r = rows::decode_statement(&st).map_err(str::to_owned)?;
        let group = file_row_room(&r.payload).ok_or_else(|| String::from("the file row names no room"))?;
        if let Some(why) = self.silent_in(&group).await {
            return Err(why);
        }
        self.sign_blob_receipt_in(&group, row, Some(sha), here).await
    }

    /// What this device last said of the bytes `sha` in the room `group`: its own
    /// newest receipt (`custody:ack:v1`), `None` where it signed none. Only the
    /// rows of its key in that room are read, and its own key's.
    ///
    /// # Errors
    /// A store that could not be read, in words.
    pub(crate) async fn own_receipt_of(&self, group: &str, own: &str, sha: [u8; 32]) -> Result<Option<OwnWord>, String> {
        use ciris_persist::federation::{custody_ack::CUSTODY_ACK_DIMENSION, edition2::index_reads::RowSelector};
        let mut signers = vec![own.to_owned()];
        if let Some(v) = self.voices().await.map_err(|r| r.to_string())?.get(group).await.map_err(|e| e.to_string())? {
            signers.push(identity_ref(&v.writer().await.map_err(|e| e.to_string())?.pen.kid));
        }
        let Some(family) = family_of_dimension(CUSTODY_ACK_DIMENSION) else { return Ok(None) };
        let dir = self.engine.federation_directory();
        let mut newest: Option<OwnWord> = None;
        for signer in signers {
            for id in rows::select(dir.as_ref(), &RowSelector::Signer(signer)).await.map_err(|e| format!("own receipts: {e}"))? {
                let Some(st) = first_statement(&self.engine, &id).await.map_err(|r| r.to_string())? else { continue };
                let Ok(r) = rows::decode_statement(&st) else { continue };
                if r.family != family || r.row_type != "scores" || receipted_object(&r.payload) != Some(sha) {
                    continue;
                }
                if newest.as_ref().is_none_or(|n| r.asserted_at_ms >= n.at_ms) {
                    newest = Some(OwnWord {
                        here: text_of(&r.payload, "custody_state").as_deref() == Some("here"),
                        size: r.payload.get_text("size").and_then(Value::as_u64),
                        at_ms: r.asserted_at_ms,
                        row: id,
                    });
                }
            }
        }
        Ok(newest)
    }

    /// **Whether this device must not sign by itself in `group` now** (CC:
    /// a device with an open request to remove it signs nothing nobody asked
    /// for in that moment; every such row would start the request's day
    /// again). Asked with the room key it would sign with
    /// (`Engine::may_sign_by_itself`); `Some(why)` while silent, waiting, or
    /// when the answer cannot be read. What the person does is never asked.
    pub(crate) async fn silent_in(&self, group: &str) -> Option<String> {
        let voice = match self.voices().await {
            Ok(v) => match v.get(group).await {
                Ok(Some(v)) => v,
                _ => return None,
            },
            Err(_) => return None,
        };
        let key = match voice.writer().await {
            Ok(w) => identity_ref(&w.pen.kid),
            Err(e) => return Some(format!("this device's room key does not open: {e}")),
        };
        match self.engine.may_sign_by_itself(&key).await {
            Ok(ciris_persist::Silence::Free) => None,
            Ok(ciris_persist::Silence::Silent { request, asked_by, .. }) => {
                let why = format!("a request to remove this device is open ({}), asked by {asked_by}", row_hex(&request));
                tracing::info!(room = %group, %why, "rooms: this device signs nothing by itself");
                Some(why)
            }
            Ok(ciris_persist::Silence::Waiting(rows)) => Some(format!("a removal request waits on {} rows", rows.len())),
            Err(e) => Some(format!("may_sign_by_itself: {e}")),
        }
    }

    /// [`Self::sign_blob_receipt`] for a file row of room `group` this node
    /// already knows the room of (its own new file). `only` names the one
    /// stored object of a chunked file to receipt (its manifest also by the
    /// stream's address); `None` receipts its manifest and every chunk. An object this node already said the same
    /// about is not receipted again, and a withdrawn file gets no `here`.
    /// Returns how many receipts were signed.
    pub async fn sign_blob_receipt_in(
        &self,
        group: &str,
        row: &RowId,
        only: Option<[u8; 32]>,
        here: bool,
    ) -> Result<usize, String> {
        use ciris_persist::federation::custody_ack::CustodyState;
        let group = group.to_owned();
        let voice = self
            .voices()
            .await
            .map_err(|r| r.to_string())?
            .get(&group)
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("this node keeps no room key in {group}"))?;
        let w = voice.writer().await.map_err(|e| e.to_string())?;
        let head = voice.head().map_err(|e| e.to_string())?;
        let dir = self.engine.federation_directory();
        if here && author_withdrew(dir.as_ref(), row).await.map_err(|r| r.to_string())? {
            return Ok(0);
        }
        let state = if here { CustodyState::Here } else { CustodyState::None };
        let said = |sha: &[u8; 32]| {
            let g = self.receipts_said.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            g.get(&(w.pen.kid, *sha)).is_some_and(|s| s.here == here)
        };
        // A chunked file is received per stored object (persist refuses a
        // whole-row receipt for one): the manifest and each chunk, each its
        // own `custody:ack:v1`.
        let file = ciris_persist::ask::blobs::file_row_of(dir.as_ref(), row)
            .await
            .map_err(|e| format!("file_row_of: {e}"))?
            .ok_or_else(|| String::from("the file row is not held"))?;
        let mut drafts = Vec::new();
        let stream = match file.address {
            ciris_persist::ask::blobs::FileAddress::Digest(_) => None,
            ciris_persist::ask::blobs::FileAddress::Stream(ref sid) => Some(sid.clone()),
        };
        if let ciris_persist::ask::blobs::FileAddress::Digest(sha) = file.address {
            if !said(&sha) {
                drafts.push((
                    sha,
                    ciris_persist::ask::blobs::own_receipt(dir.as_ref(), &w.pen, row, state, RoomVoice::Private(&head), now_ms())
                        .await
                        .map_err(|e| format!("own_receipt: {e}"))?,
                ));
            }
        } else {
            // Edge asks for the manifest's receipt by the stream's address
            // (`file-` and 64 hex digits), not by the manifest's digest.
            let by_stream = only.is_some_and(|sha| stream.as_deref() == Some(format!("file-{}", hex::encode(sha)).as_str()));
            let shas = match only {
                Some(sha) if !by_stream => vec![sha],
                _ => {
                    let plan = match self.engine.file_plan(row).await.map_err(|e| format!("file_plan: {e}"))? {
                        Some(plan) => plan,
                        // Cut with the file: `sign_owed_receipts` says it,
                        // from what this node said before.
                        None if by_stream && !here => return Ok(0),
                        None => return Err(String::from("the chunked file's manifest is not held")),
                    };
                    let mut shas = vec![plan.manifest];
                    if by_stream {
                        // The manifest alone was asked for.
                    } else if let Some(list) = self.engine.file_chunks(row, 0, 1 << 20).await.map_err(|e| format!("file_chunks: {e}"))? {
                        shas.extend(list.into_iter().map(|c| c.sha256));
                    }
                    shas
                }
            };
            for sha in shas.into_iter().filter(|s| !said(s)) {
                drafts.push((
                    sha,
                    self.engine
                        .own_file_blob_receipt(&w.pen, row, &sha, state, RoomVoice::Private(&head), now_ms())
                        .await
                        .map_err(|e| format!("own_file_blob_receipt: {e}"))?,
                ));
            }
        }
        if drafts.is_empty() {
            return Ok(0);
        }
        let m = self.mesh().ok_or_else(|| String::from("no mesh"))?;
        let blobs = {
            let g = m.handle().await;
            g.as_ref().and_then(|h| h.blobs()).ok_or_else(|| String::from("no Files plane"))?
        };
        let n = drafts.len();
        let mut last = None;
        for (sha, draft) in drafts {
            let signed = w.sign(&draft).await.map_err(|e| format!("sign: {e}"))?;
            last = Some(blobs.put_receipt(signed.into()).await.map_err(|e| format!("put_receipt: {e:?}"))?);
            self.receipts_said
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert((w.pen.kid, sha), Said { here, file: here.then_some(*row) });
        }
        tracing::info!(room = %group, row = %row_hex(row), here, receipts = n, outcome = ?last, "rooms: this node's receipt for a private room's file is signed");
        self.wake().await;
        Ok(n)
    }

    /// **Sign the file receipts this node owes** in its private rooms: a
    /// `here` for each stored object it holds and never receipted, a `none`
    /// for each it said it holds and no longer does. Edge asks for a receipt
    /// once, when it keeps or cuts the bytes; one that could not be signed
    /// then (and every one lost to the misread room, see [`file_row_room`])
    /// is signed here. What is owed a `none` is read from the receipts, not
    /// the files: a cut takes a chunked file's manifest along, and with it the
    /// list of its chunks. An object of a withdrawn file gets its `none` at
    /// once; another one missing for less than [`RECEIPT_MISSING_FOR`] is only
    /// counted.
    ///
    /// # Errors
    /// A store that could not be read, in words.
    pub async fn sign_owed_receipts(&self) -> Result<OwedReceipts, String> {
        use ciris_persist::ask::blobs::{self, FileAddress};
        let words = |r: Refusal| r.to_string();
        let mut pens: BTreeMap<String, Digest32> = BTreeMap::new();
        for v in self.voices().await.map_err(words)?.all().await.map_err(|e| e.to_string())? {
            let kid = v.writer().await.map_err(|e| e.to_string())?.pen.kid;
            pens.insert(v.group, kid);
        }
        if pens.is_empty() {
            return Ok(OwedReceipts::default());
        }
        let own: BTreeSet<Digest32> = pens.values().copied().collect();
        let dir = self.engine.federation_directory();
        let in_family = |dimension: &'static str| {
            let dir = Arc::clone(&dir);
            async move {
                let Some(fam) = family_of_dimension(dimension) else { return Ok(Vec::new()) };
                rows::rows_by_family(dir.as_ref(), &fam).await.map_err(|e| format!("{dimension} rows: {e}"))
            }
        };
        // What this node last said about each object.
        let mut last: BTreeMap<(Digest32, [u8; 32]), (u64, bool, String)> = BTreeMap::new();
        for id in in_family(ciris_persist::federation::custody_ack::CUSTODY_ACK_DIMENSION).await? {
            let Some(st) = first_statement(&self.engine, &id).await.map_err(words)? else { continue };
            let Ok(r) = rows::decode_statement(&st) else { continue };
            if r.row_type != "scores" || !own.contains(&r.kid) {
                continue;
            }
            let (Some(object), Some(group)) = (receipted_object(&r.payload), file_row_room(&r.payload)) else { continue };
            let here = text_of(&r.payload, "custody_state").as_deref() == Some("here");
            if last.get(&(r.kid, object)).is_none_or(|(at, ..)| r.asserted_at_ms >= *at) {
                last.insert((r.kid, object), (r.asserted_at_ms, here, group));
            }
        }
        {
            let mut g = self.receipts_said.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            for (k, (_, here, _)) in &last {
                g.entry(*k).or_insert(Said { here: *here, file: None }).here = *here;
            }
        }
        // A look, which marks nothing as used: what was used least is dropped first.
        let held = |sha: [u8; 32]| async move { self.engine.has_blobs(&[sha]).await.map(|held| held == [true]).map_err(|e| format!("blob: {e}")) };
        let mut out = OwedReceipts::default();
        // The file row a receipt for an object is built from: the row naming
        // it, else any chunked file of the room (a receipt carries the row's
        // placement and no name of the row).
        let mut row_of: BTreeMap<[u8; 32], RowId> = BTreeMap::new();
        let mut chunked_in: BTreeMap<String, RowId> = BTreeMap::new();
        for id in in_family(FILE_DIMENSION).await? {
            let Some(st) = first_statement(&self.engine, &id).await.map_err(words)? else { continue };
            let Ok(r) = rows::decode_statement(&st) else { continue };
            let Some(group) = file_row_room(&r.payload).filter(|g| r.row_type == "scores" && pens.contains_key(g)) else {
                continue;
            };
            let Ok(Some(file)) = blobs::file_row_of(dir.as_ref(), &id).await else { continue };
            if file.bytes.is_some() {
                continue;
            }
            let objects: Vec<[u8; 32]> = match file.address {
                FileAddress::Digest(sha) => {
                    row_of.insert(sha, id);
                    vec![sha]
                }
                FileAddress::Stream(_) => {
                    chunked_in.entry(group.clone()).or_insert(id);
                    let Ok(Some(plan)) = self.engine.file_plan(&id).await else { continue };
                    let Ok(Some(chunks)) = self.engine.file_chunks(&id, 0, 1 << 20).await else { continue };
                    std::iter::once(plan.manifest).chain(chunks.into_iter().map(|c| c.sha256)).collect()
                }
            };
            {
                let mut g = self.receipts_said.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                for sha in &objects {
                    if let Some(s) = g.get_mut(&(pens[&group], *sha)) {
                        s.file = Some(id);
                    }
                }
            }
            for sha in objects {
                if !held(sha).await? {
                    continue;
                }
                if self.silent_in(&group).await.is_some() {
                    out.missing += 1;
                    break;
                }
                match self.sign_blob_receipt_in(&group, &id, Some(sha), true).await {
                    Ok(n) => out.signed += n,
                    Err(e) => {
                        out.failed += 1;
                        tracing::warn!(row = %row_hex(&id), error = %e, "rooms: a file receipt this node owes was not signed");
                        break;
                    }
                }
            }
        }
        for ((kid, sha), (_, _, group)) in last.iter().filter(|(_, (_, here, _))| *here) {
            if held(*sha).await? {
                self.receipts_missing.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(sha);
                continue;
            }
            let since = {
                let mut g = self.receipts_missing.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                g.entry(*sha).or_insert_with(std::time::Instant::now).elapsed()
            };
            let file = {
                let g = self.receipts_said.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                g.get(&(*kid, *sha)).and_then(|s| s.file)
            };
            let withdrawn = match &file {
                Some(f) => author_withdrew(dir.as_ref(), f).await.map_err(words)?,
                None => false,
            };
            if !withdrawn && since < RECEIPT_MISSING_FOR {
                out.missing += 1;
                continue;
            }
            let Some(row) = file.or_else(|| row_of.get(sha).copied()).or_else(|| chunked_in.get(group).copied()) else {
                continue;
            };
            if self.silent_in(group).await.is_some() {
                out.missing += 1;
                continue;
            }
            match self.sign_blob_receipt_in(group, &row, Some(*sha), false).await {
                Ok(n) => out.signed += n,
                Err(e) => {
                    out.failed += 1;
                    tracing::warn!(room = %group, error = %e, "rooms: this node no longer holds a file object and could not say so");
                }
            }
        }
        Ok(out)
    }

    /// Resolves when a file's withdrawal was admitted here.
    pub async fn file_withdrawn(&self) {
        self.file_withdrawn.notified().await;
    }

    /// Edge's file events, taken once the mesh is up (`None` until then, and
    /// after they were taken).
    pub async fn blob_events(&self) -> Option<tokio::sync::mpsc::Receiver<ciris_edge::mesh::wire::blob::BlobEvent>> {
        let m = self.mesh()?;
        let g = m.handle().await;
        g.as_ref().and_then(|h| h.blobs()).and_then(|b| b.events())
    }

    pub async fn sync_bindings(&self) {
        let Ok(voices) = self.voices().await else {
            return;
        };
        if self.bindings.needs_restore() {
            match voices.kept_bindings().await {
                Ok(Some(kept)) => {
                    let (h, n) = (kept.held.len(), kept.nodes.len());
                    self.bindings.restore(kept);
                    self.note(format!("bindings: read back {h} opened and {n} noted node(s) kept before the restart"));
                }
                Ok(None) => {}
                Err(e) => self.note(format!("bindings: the kept state is unread: {e}")),
            }
        }
        if self.bindings.take_dirty() {
            if let Err(e) = voices.put_kept_bindings(&self.bindings.kept()).await {
                self.note(format!("bindings: not kept: {e}"));
            }
        }
    }

    /// The person behind `room_key` in `room`, when this node has opened
    /// that room key's binding. `None`: not known here (never a guess).
    #[must_use]
    // ─── display names (0.6.7) ───────────────────────────────────────────

    fn names(&self) -> std::sync::MutexGuard<'_, Names> {
        self.names.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Read the kept names into memory, once. Call before naming rows.
    pub async fn names_ready(&self) {
        let _ = self
            .names_loaded
            .get_or_try_init(|| async {
                let rows = self.voices().await.map_err(|e| e.to_string())?.name_list().await.map_err(|e| e.to_string())?;
                let mut n = self.names();
                for (k, v) in rows {
                    let mut it = k.splitn(4, '/');
                    let (_, kind, a, b) = (it.next(), it.next(), it.next(), it.next());
                    match (kind, a, b) {
                        (Some("self"), Some(owner), None) => {
                            crate::names::remember_owner_name(owner, &v);
                            n.own.insert(owner.to_owned(), v);
                        }
                        (Some("given"), Some(person), None) => {
                            if let Some((at, name)) = v.split_once('\n') {
                                n.given.insert(person.to_owned(), (at.parse().unwrap_or(0), name.to_owned()));
                            }
                        }
                        (Some("alias"), Some(owner), Some(person)) => {
                            n.alias.insert((owner.to_owned(), person.to_owned()), v);
                        }
                        (Some("room"), Some(owner), Some(group)) => {
                            n.room.insert((owner.to_owned(), group.to_owned()), v);
                        }
                        _ => {}
                    }
                }
                Ok::<(), String>(())
            })
            .await
            .map_err(|e| tracing::warn!(error = %e, "rooms: the kept display names were not read"));
    }

    /// What `owner` calls themselves here, and where that came from: `set`
    /// (stated through the node), or `setup` (the label typed when the
    /// owner's key was made on this device, adopted the first time it is
    /// read). `None`: no name.
    pub async fn own_name(&self, owner: &str) -> Option<(String, &'static str)> {
        self.names_ready().await;
        if let Some(n) = self.names().own.get(owner).cloned() {
            return (!n.is_empty()).then_some((n, "set"));
        }
        // Set on another device of the person and published in their rooms
        // (a device joined by the add-device code): the person set it.
        if let Some((_, n)) = self.names().given.get(owner).cloned().filter(|(_, n)| !n.is_empty()) {
            return Some((n, "set"));
        }
        let label = crate::names::setup_label().and_then(|l| clean_name(&l).ok().flatten())?;
        // Adopted: it is this person's name from now on, and it is written
        // into their rooms like one they stated.
        if self.set_own_name(owner, Some(label.clone())).await.is_ok() {
            tracing::info!(owner, "names: the label typed at setup is adopted as the owner's display name");
        }
        Some((label, "setup"))
    }

    /// State (or clear, `None`) what `owner` calls themselves. It is written
    /// into the owner's rooms by [`Self::publish_name`].
    pub async fn set_own_name(&self, owner: &str, name: Option<String>) -> Result<(), Refusal> {
        self.names_ready().await;
        let v = name.unwrap_or_default();
        self.voices().await?.name_put(&format!("name/self/{owner}"), &v).await.map_err(store)?;
        self.names().own.insert(owner.to_owned(), v.clone());
        crate::names::remember_owner_name(owner, &v);
        self.names_dirty.store(true, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }

    /// What `owner` calls `person` (`None` clears it).
    pub async fn set_alias(&self, owner: &str, person: &str, name: Option<String>) -> Result<(), Refusal> {
        self.names_ready().await;
        let key = format!("name/alias/{owner}/{person}");
        let k = (owner.to_owned(), person.to_owned());
        match name {
            Some(n) => {
                self.voices().await?.name_put(&key, &n).await.map_err(store)?;
                self.names().alias.insert(k, n);
            }
            None => {
                self.voices().await?.name_del(&key).await.map_err(store)?;
                self.names().alias.remove(&k);
            }
        }
        Ok(())
    }

    /// What `owner` calls the room `group` (`None` clears it).
    pub async fn set_room_label(&self, owner: &str, group: &str, name: Option<String>) -> Result<(), Refusal> {
        self.names_ready().await;
        let key = format!("name/room/{owner}/{group}");
        let k = (owner.to_owned(), group.to_owned());
        match name {
            Some(n) => {
                self.voices().await?.name_put(&key, &n).await.map_err(store)?;
                self.names().room.insert(k, n);
            }
            None => {
                self.voices().await?.name_del(&key).await.map_err(store)?;
                self.names().room.remove(&k);
            }
        }
        Ok(())
    }

    /// `(alias, given)` for `person` as `owner` sees them: the owner's own
    /// label for them, and what the person calls themselves.
    #[must_use]
    pub fn names_for(&self, owner: &str, person: &str) -> (Option<String>, Option<String>) {
        let n = self.names();
        let alias = n.alias.get(&(owner.to_owned(), person.to_owned())).cloned();
        let given = if owner == person {
            // A device joined by the add-device code never held the name
            // its person set on their first device: it reads the name the
            // person published in their rooms instead (client dial 12-11:
            // "No name yet" on the joined device).
            n.own
                .get(owner)
                .filter(|g| !g.is_empty())
                .cloned()
                .or_else(|| n.given.get(person).map(|(_, name)| name.clone()))
        } else {
            n.given.get(person).map(|(_, name)| name.clone())
        }
        .filter(|g| !g.is_empty());
        (alias, given)
    }

    /// The one name to show for `person` to `owner`: the owner's label for
    /// them, else what the person calls themselves, else none. Memory only:
    /// call [`Self::names_ready`] first.
    #[must_use]
    pub fn display_name(&self, owner: &str, person: &str) -> Option<String> {
        let (alias, given) = self.names_for(owner, person);
        alias.or(given)
    }

    /// The owner's own label for a room. Memory only.
    #[must_use]
    pub fn room_label(&self, owner: &str, group: &str) -> Option<String> {
        self.names().room.get(&(owner.to_owned(), group.to_owned())).cloned()
    }

    /// Write the owner's name into every room of theirs that does not carry
    /// it yet: one `chat:name:v1` row per room, signed by their key there.
    /// Returns the rows written. A room the person is not seated in yet is
    /// tried again on a later pass.
    pub async fn publish_name(&self, person: &Writer) -> usize {
        let owner = person.iss().to_owned();
        // Adopts the label typed at setup when no name was stated yet; on a
        // device added later, the name its person published elsewhere, so a
        // room only this device is in carries the person's name too.
        let adopted = self.own_name(&owner).await;
        // A name this node holds itself is written as it stands (an empty
        // one clears it in the rooms); with none, the adopted one.
        let stated = self.names().own.get(&owner).cloned();
        let Some(raw) = stated.or(adopted.map(|(n, _)| n)) else {
            return 0;
        };
        let Ok(voices) = self.voices().await else { return 0 };
        let Ok(rooms) = self.rooms_of(&owner).await else {
            self.names_dirty.store(true, std::sync::atomic::Ordering::Relaxed);
            return 0;
        };
        let mut wrote = 0usize;
        for room in rooms {
            let key = format!("name/sent/{owner}/{}", room.group);
            let sent = voices.name_get(&key).await.ok().flatten();
            if sent.as_deref() == Some(raw.as_str()) || (sent.is_none() && raw.is_empty()) {
                continue;
            }
            let inner = map(vec![("t", t("name")), ("name", t(&raw))]);
            match self.send_dimension(&room, person, NAME_DIMENSION, &inner, None).await {
                Ok(_) => {
                    if let Err(e) = voices.name_put(&key, &raw).await {
                        tracing::debug!(error = %e, "names: the sent marker was not kept; the name row is written again later");
                    }
                    wrote += 1;
                }
                Err(r) => {
                    // Not seated yet, or no key to seal under: a later pass.
                    self.names_dirty.store(true, std::sync::atomic::Ordering::Relaxed);
                    tracing::debug!(room = %room.group, refusal = %r, "names: the owner's name row was not written in this room yet");
                }
            }
        }
        if wrote > 0 {
            tracing::info!(owner = %owner, rooms = wrote, "names: the owner's display name was written into their rooms");
        }
        wrote
    }

    /// Read the `chat:name:v1` rows of the rooms that received one, and keep
    /// each author's latest as what that person calls themselves. A row is
    /// attributed only to the person a binding THIS node opened names for
    /// the room key that signed it (a public room's key is the person).
    ///
    /// 0.7.8: a room whose names cannot be read yet is not given up after 12
    /// passes. It waits, and is read again when a row lands that names what
    /// it waits for (`rooms/names_owed.rs`). And the first pass after a
    /// start reads the rooms with a member whose person is not known here.
    pub async fn learn_names(&self) {
        let first = self.names_owed().start();
        if first {
            self.names_owed_at_start().await;
        }
        self.read_names_owed(names_owed::NamesOwed::read).await;
    }

    /// Read the rooms that are due. `done` tells the list what came of each: a
    /// pass ([`names_owed::NamesOwed::read`]) or a look between two passes
    /// ([`names_owed::NamesOwed::looked`]). One reading at a time.
    async fn read_names_owed(&self, done: fn(&mut names_owed::NamesOwed, &str, names_owed::Unread) -> Option<bool>) {
        let _one = self.names_look.reading.lock().await;
        let due = self.names_owed().due();
        if due.is_empty() {
            return;
        }
        self.names_ready().await;
        for group in due {
            // 0.7.9: a member whose person is not known here is waited for as
            // a name is, also one who has no name.
            let people = self.know_the_people_in(&group).await;
            // Where the store did not answer, the room is read again.
            let mut unread = self.learn_names_in(&group).await.unwrap_or_else(|_| names_owed::Unread::room(&group));
            unread.names.extend(people);
            let mark = done(&mut self.names_owed(), &group, unread);
            // A room that waits is marked, so it still waits after a restart.
            if let Some(owed) = mark {
                self.keep_names_owed(&group, owed).await;
            }
        }
    }

    /// What the name rows of `group` still wait for: nothing when each was
    /// read and given to its person.
    async fn learn_names_in(&self, group: &str) -> Result<names_owed::Unread, Refusal> {
        let Some(view) = self.view(group).await? else {
            return Ok(names_owed::Unread::room(group));
        };
        let voices = self.voices().await?;
        // This node's own voice in the room, skipped only when this node
        // holds its person's name itself: a later device signs as its
        // person's voice, so the name row its person's other device wrote
        // is "its own voice's" and is the one row it needs (client dial
        // 12-12: "No name yet" on the joined device).
        let own_voice: Option<(String, String)> = match voices.get(group).await.map_err(store)? {
            Some(v) => v.writer().await.ok().map(|w| (w.pen.iss, v.person.clone())),
            None => None,
        };
        let mine: Option<String> = own_voice
            .as_ref()
            .filter(|(_, person)| self.names().own.get(person).is_some_and(|n| !n.is_empty()))
            .map(|(iss, _)| iss.clone());
        let held = self.held_where(group, NAME_DIMENSION, |f| f.is(NAME_DIMENSION)).await?;
        let mut unread = names_owed::Unread::default();
        let mut latest: BTreeMap<String, (u64, String)> = BTreeMap::new();
        for h in held.iter().filter(|h| h.row.row_type == "scores") {
            let dim = text_of(&h.row.payload, ciris_persist::federation::envelope::paths::DIMENSION);
            if dim.as_deref() != Some(NAME_DIMENSION) {
                continue;
            }
            let Some(author) = h.row.author.clone() else { continue };
            if mine.as_deref() == Some(author.as_str()) {
                continue;
            }
            let Some(inner) = self.open(&view, h).await.ok().and_then(|o| o.0) else {
                unread.key = true;
                continue;
            };
            if text_of(&inner, "t").as_deref() != Some("name") {
                continue;
            }
            // A name this node would not accept from its own owner is not
            // kept from anyone else; an empty one clears.
            let Ok(name) = clean_name(&text_of(&inner, "name").unwrap_or_default()) else {
                continue;
            };
            let at = h.row.asserted_at_ms;
            if latest.get(&author).is_none_or(|(t0, _)| at >= *t0) {
                latest.insert(author, (at, name.unwrap_or_default()));
            }
        }
        for (author, (at, name)) in latest {
            let person = match &own_voice {
                // This node's own voice is its own person's.
                Some((iss, person)) if *iss == author => Some(person.clone()),
                _ if view.private => match self.person_behind(group, &author) {
                    Some(p) => Some(p),
                    // No binding exchanged with that key (this node's key
                    // came later, as its person's second device: the
                    // exchange is inviter <-> joiner only). The key's in-room
                    // owner binding names its node, a row every member holds,
                    // and the node's owner is the person (CIRISServer#991).
                    //
                    // 0.7.8: read from the ROWS held, in a room this person
                    // has a voice in. Through 0.7.7 the node was taken only
                    // from the note an envelope leaves, and a later device
                    // gets the binding as a row: on a person's second
                    // device no contact had a name (field, 2026-12-23).
                    None if own_voice.is_some() => match self.person_by_held_binding(group, &author).await {
                        Ok(p) => Some(p),
                        // A node whose owner does not read here yet.
                        Err(nodes) => {
                            unread.names.extend(nodes);
                            None
                        }
                    },
                    None => None,
                },
                _ => Some(author.clone()),
            };
            let Some(person) = person else {
                // A row that names the room or this room key may tell.
                unread.names.insert(group.to_owned());
                unread.names.insert(author);
                continue;
            };
            let newer = self.names().given.get(&person).is_none_or(|(t0, _)| at > *t0);
            if newer {
                voices
                    .name_put(&format!("name/given/{person}"), &format!("{at}\n{name}"))
                    .await
                    .map_err(store)?;
                self.names().given.insert(person.clone(), (at, name));
                crate::shared_read::changed();
                tracing::info!(person = %person, room = %group, "names: a person's display name was read from their signed row");
            }
        }
        Ok(unread)
    }

    pub fn person_behind(&self, room: &str, room_key: &str) -> Option<String> {
        self.bindings.get(room, room_key).map(|b| b.person).or_else(|| {
            let held = self.held_people.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            held.get(&(room.to_owned(), room_key.to_owned())).cloned()
        })
    }

    pub fn calls(&self) -> Arc<crate::call_routes::Calls> {
        Arc::clone(
            self.calls
                .get_or_init(|| crate::call_routes::Calls::new(self.clone())),
        )
    }

    /// The bindings this node has itself opened (rev 8: the only tie from a
    /// room key to a node, [`crate::room_binding`]).
    #[must_use]
    pub fn bindings(&self) -> &crate::room_binding::OpenedBindings {
        &self.bindings
    }

    /// The node `room_key` reaches in `room`, only through a binding this
    /// node opened ([`crate::room_binding::node_of_room_key`]).
    pub async fn node_of_room_key(&self, room: &str, room_key: &str) -> Option<String> {
        crate::room_binding::node_of_room_key(&self.engine, &self.bindings, room, room_key).await
    }

    /// The running mesh this host uses.
    #[must_use]
    pub fn mesh_runtime(&self) -> Option<Arc<crate::mesh_runtime::MeshRuntime>> {
        self.mesh()
    }

    pub(crate) fn set_ring_sink(&self, tx: tokio::sync::mpsc::UnboundedSender<([u8; 32], Vec<u8>)>) {
        *self
            .inbox
            .ring_sink
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(tx);
    }

    /// What became of an envelope this node sent.
    #[must_use]
    pub fn envelope_outcome(&self, id: &[u8; 16]) -> Option<String> {
        self.inbox.outcome(id)
    }

    /// The voice held here whose thumbprint is `rcpt`: its room, its X-Wing
    /// secret and its identity reference.
    pub(crate) async fn voice_secret(&self, rcpt: &[u8; 32]) -> Option<(String, XWingSecretKey, String)> {
        let voices = self.voices().await.ok()?;
        for v in voices.all().await.ok()? {
            let w = v.writer().await.ok()?;
            if w.pen.kid == *rcpt {
                return Some((v.group.clone(), v.xwing().ok()?, w.pen.iss));
            }
        }
        None
    }

    /// The room key held here that opens `bytes`, an envelope addressed to this
    /// NODE: its room, its identity reference, its thumbprint and the text
    /// ([`crate::call_ring`] writes to a person's own first device so).
    pub(crate) async fn opened_for_this_node(&self, info: &[u8], bytes: &[u8]) -> Option<(String, String, [u8; 32], Vec<u8>)> {
        for v in self.voices().await.ok()?.all().await.ok()? {
            let (Ok(w), Ok(sk)) = (v.writer().await, v.xwing()) else { continue };
            if let Ok(pt) = Rooms::open_sealed(&sk, info, bytes) {
                return Some((v.group.clone(), w.pen.iss, w.pen.kid, pt.to_vec()));
            }
        }
        None
    }

    /// The person's voice in a private room held here, and its X-Wing
    /// public key. The voice is announced to the mailbox (so a ring to it
    /// is delivered here).
    pub async fn voice_kem(&self, room: &RoomView, person: &str) -> Option<(String, Vec<u8>)> {
        let v = self
            .voices()
            .await
            .ok()?
            .get(&room.group)
            .await
            .ok()??;
        if v.person != person {
            return None;
        }
        let _ = self.answer_for(person).await;
        Some((v.writer().await.ok()?.pen.iss, v.kem_pub().ok()?))
    }

    /// The person's voice's current epoch in a private room, minting (and
    /// granting to the wrap set) when it has none.
    pub async fn ensure_key(&self, room: &RoomView, person: &Writer) -> Result<u64, Refusal> {
        let (w, voice) = self.writer_in(room, person).await?;
        let Some(voice) = voice else {
            return Err(Refusal::new(409, "call_room_has_no_key", "a public room has no room key"));
        };
        let _ = self.ensure_mint_to_write(room, &w, &voice).await?;
        let minter = self.writes_as(&room.group, &w).await;
        let rid = RoomId(room.group.clone());
        let g = self.keys().await?;
        g.k().current_key(&rid, &minter)
            .map(|(n, _)| n.epoch)
            .ok_or_else(|| keys_err(RoomsError::KeyNotHeld))
    }

    /// A room key's `kem_xwing_pubkey`, from its held `key:record`.
    pub async fn voice_kem_of(&self, voice: &str) -> Option<Vec<u8>> {
        self.kem_of(voice).await.ok().flatten()
    }

    /// Every live key `room` seats, with the voice it speaks for and its
    /// `kem_xwing_pubkey`: each device of each member. A key whose record is
    /// not held is left out (logged).
    pub(crate) async fn seated_devices(&self, room: &str) -> Vec<SeatedDevice> {
        let keys = match self.seated_keys(room).await {
            Ok(k) => k,
            Err(e) => {
                tracing::info!(room, refusal = %e, "rooms: the room's keys do not read");
                return Vec::new();
            }
        };
        let mut out = Vec::new();
        for (voice, key) in keys {
            match self.voice_kem_of(&key).await {
                Some(kem) => out.push(SeatedDevice { voice, key, kem }),
                None => tracing::info!(room, %voice, %key, "rooms: no kem_xwing_pubkey held for a device's room key"),
            }
        }
        out
    }

    /// The room's call rows (`chat:call:v1`) held here, each opened when
    /// this node holds its key.
    pub async fn call_rows(&self, room: &RoomView) -> Vec<CallRow> {
        self.call_rows_since(room, 0).await
    }

    /// [`Self::call_rows`] stated at `since_ms` or later. Only those are read:
    /// the room list asks every room for its live call, and until 0.7.7 each
    /// time every message of every room was read for it (a person's 1,000
    /// messages in four rooms made the list 80 times slower).
    pub async fn call_rows_since(&self, room: &RoomView, since_ms: u64) -> Vec<CallRow> {
        const CALL: &str = crate::call_routes::CALL_DIMENSION;
        let Some(fam) = family_of_dimension(CALL) else { return Vec::new() };
        let Ok(of_rooms) = self.content_of(&fam).await else {
            return Vec::new();
        };
        let Some(here) = of_rooms.get(room.group.as_str()) else { return Vec::new() };
        let withdrawn: BTreeSet<RowId> = here.iter().filter_map(|(_, f)| f.withdraws()).collect();
        let Ok(held) = self.held_where(&room.group, CALL, |f| f.is(CALL) && f.at_ms >= since_ms).await else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for h in &held {
            let inner = self.open(room, h).await.ok().and_then(|o| o.0);
            let inner = inner.filter(|v| text_of(v, "t").as_deref() == Some("call"));
            out.push(CallRow {
                row: row_hex(&h.row.row_id),
                author: h.row.author.clone().unwrap_or_default(),
                key: identity_ref(&h.row.kid),
                at_ms: h.row.asserted_at_ms,
                call_id: inner
                    .as_ref()
                    .and_then(|v| bytes_of(v, "call_id"))
                    .and_then(|b| b.try_into().ok()),
                video: inner
                    .as_ref()
                    .is_some_and(|v| matches!(v.get_text("video"), Some(Value::Bool(true)))),
                alert: inner.as_ref().and_then(|v| text_of(v, "alert")),
                withdrawn: withdrawn.contains(&h.row.row_id),
            });
        }
        out
    }
    /// What the mail reader did with each envelope (acted on, refused and
    /// why), newest last: the diagnostics a caller cannot see in a log.
    #[must_use]
    pub fn notes(&self) -> Vec<String> {
        self.notes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn note(&self, s: String) {
        tracing::info!("rooms: {s}");
        let mut n = self.notes.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        n.push(s);
        let len = n.len();
        if len > 64 {
            n.drain(..len - 64);
        }
    }

    /// A host over `engine`, with this process's mesh (if one runs) and its
    /// inbox. `data_dir` holds the sealed voices file.
    #[must_use]
    pub fn new(
        engine: Arc<Engine>,
        data_dir: std::path::PathBuf,
        mesh: Option<Arc<crate::mesh_runtime::MeshRuntime>>,
        inbox: Arc<Inbox>,
    ) -> Self {
        Self {
            engine,
            mesh,
            inbox,
            data_dir,
            voices: Arc::new(tokio::sync::OnceCell::new()),
            recipients: Arc::new(Mutex::new(BTreeSet::new())),
            notes: Arc::new(Mutex::new(Vec::new())),
            calls: Arc::new(std::sync::OnceLock::new()),
            bindings: Arc::new(crate::room_binding::OpenedBindings::default()),
            handed: Arc::new(Mutex::new(BTreeSet::new())),
            rate_waits: Arc::new(Mutex::new(BTreeMap::new())),
            claimed_unseated: Arc::new(Mutex::new(BTreeSet::new())),
            names: Arc::new(Mutex::new(Names::default())),
            names_loaded: Arc::new(tokio::sync::OnceCell::new()),
            names_pending: Arc::default(),
            names_look: Arc::default(),
            texts_owed: Arc::default(),
            names_dirty: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            notify: Arc::default(),
            teller: Arc::default(),
            waking: Arc::default(),
            arrived: Arc::default(),
            first_waited_for: Arc::default(),
            asked: Arc::default(),
            public_rooms: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            rooms_changed: Arc::new(tokio::sync::Notify::new()),
            own_named_ms: Arc::default(),
            up_since_ms: now_ms(),
            held_people: Arc::default(),
            ask_own_devices: Arc::new(tokio::sync::Notify::new()),
            contact_came: Arc::new(tokio::sync::Notify::new()),
            parked_on: Arc::new(Mutex::new(BTreeMap::new())),
            mail_lock: Arc::new(tokio::sync::Mutex::new(())),
            admitted_primed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            grants_waiting: Arc::new(std::sync::Mutex::new(BTreeSet::new())),
            receipts_said: ReceiptsSaid::default(),
            receipts_missing: Arc::default(),
            file_withdrawn: Arc::default(),
            group_seats: Arc::default(),
            connect: Arc::default(),
            views: Arc::default(),
            duties: Arc::default(),
            content: Arc::default(),
            opened: Arc::default(),
            grants_in: Arc::default(),
            carried: Arc::default(),
            reached: Arc::default(),
            reach_owed: Arc::default(),
            installed: Arc::default(),
            device_placed: Arc::default(),
            second_key_at: Arc::default(),
            dials: Arc::default(),
            redials: Arc::default(),
            addresses_told: Arc::default(),
            addresses_telling: Arc::default(),
            yeses: Arc::default(),
        }
    }

    /// The inbox edge delivers to (its `arrived` wakes the mail loop).
    #[must_use]
    pub fn inbox(&self) -> &Arc<Inbox> {
        &self.inbox
    }

    fn mesh(&self) -> Option<Arc<crate::mesh_runtime::MeshRuntime>> {
        self.mesh.clone().or_else(crate::mesh_runtime::current)
    }

    /// This node no longer needs a link to `node` (a removed contact).
    pub async fn unwant_peer(&self, node: &str) {
        if let Some(m) = self.mesh() {
            m.unwant_peer(node).await;
        }
    }

    /// Keep the public owner binding of this node until its owner announces it.
    pub(crate) async fn keep_announcement(&self, node: &str, statement: &[u8]) -> Result<(), Refusal> {
        self.voices().await?.keep_announcement(node, statement).await.map_err(store)
    }

    /// The one kept by [`Self::keep_announcement`].
    pub(crate) async fn kept_announcement(&self, node: &str) -> Result<Option<Vec<u8>>, Refusal> {
        self.voices().await?.announcement(node).await.map_err(store)
    }

    async fn voices(&self) -> Result<&Voices, Refusal> {
        self.voices
            .get_or_try_init(|| Voices::open(&self.engine, &self.data_dir))
            .await
            .map_err(store)
    }

    /// The mesh's handle, held for reading while the room-key store is used.
    async fn keys(&self) -> Result<KeysGuard, Refusal> {
        let Some(m) = self.mesh() else {
            return Err(said(
                503,
                "chat.room_keys_unavailable", "This device has no room keys right now.",
                "no mesh runs here, or its sealed room-key store did not open",
            ));
        };
        let g = m.handle().await;
        if g.as_ref().and_then(|h| h.rooms()).is_none() {
            return Err(said(
                503,
                "chat.room_keys_unavailable", "This device has no room keys right now.",
                "no mesh runs here, or its sealed room-key store did not open",
            ));
        }
        Ok(KeysGuard(g))
    }

    /// Tell the mailbox which identity ids this node answers for: the
    /// person's, this node's key, and every room key it holds. Replaces the
    /// set when it changed. The mailbox keeps [`MAILBOX_IDS_KEPT`] of them.
    async fn answer_for(&self, person: &str) -> Result<(), Refusal> {
        let mut ids: BTreeSet<[u8; 32]> = BTreeSet::new();
        // The two ids that are told FIRST, so the mailbox's bound on the
        // list never cuts them (see where the list is told, below).
        let person_id = identity_ref_thumbprint(person);
        let mut node_id: Option<[u8; 32]> = None;
        // Each room voice's ids, as `mailbox_ids` takes them.
        let mut voice_ids: Vec<Vec<[u8; 32]>> = Vec::new();
        if let Some(p) = person_id {
            ids.insert(p);
        }
        // This node's own key (CIRISServer#1073): while a room key of this
        // node is not seated yet (a join's proposal, rows and binding
        // challenge), the inviter addresses its mail to this node's key,
        // which routes at once (edge `mail_claim`: `node_answers_for`); the
        // room key would be refused until the widening that seats it counts.
        if let Some(n) = self.mesh().and_then(|m| identity_ref_thumbprint(m.key_id())) {
            ids.insert(n);
            node_id = Some(n);
        }
        let mut unreadable = 0usize;
        // A room key claimed BEFORE it is seated is claimed again once it is
        // (CIRISServer 0.6.7). A peer's mailbox checks a claim against its
        // own store (edge `mail_claim`): a room key it knows, of a node it
        // does not yet place in the room, is REFUSED, and a refused claim is
        // put to the store again only 30 s after the store next changes.
        // Until then nothing addressed to the key is routed to this node:
        // a call's ring had no route for the first half minute in a room.
        // A list without the id drops the peer's refusal; the full list
        // that follows is checked afresh, against a store that now seats
        // the key.
        let told_before = self
            .recipients
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let waiting = self
            .claimed_unseated
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let mut reclaim: BTreeSet<[u8; 32]> = BTreeSet::new();
        for v in self.voices().await?.all().await.map_err(store)? {
            let w = v.writer().await;
            if w.is_err() {
                unreadable += 1;
            }
            if let Ok(w) = w {
                let mut of_voice = vec![w.pen.kid];
                // Mail is addressed to a person's roster, never one of its
                // keys (Eric, 2026-12-07): a later device's key answers for
                // the voice it is a key of.
                if let Some(voice) = identity_ref_thumbprint(&w.pen.iss) {
                    of_voice.push(voice);
                }
                let was_waiting = of_voice.iter().any(|i| waiting.contains(i));
                let first_tell = of_voice.iter().any(|i| !told_before.contains(i));
                if was_waiting || first_tell {
                    let seated = matches!(
                        self.view(&v.group).await,
                        Ok(Some(room)) if room.roster.contains(&w.pen.iss)
                    );
                    let mut cu = self
                        .claimed_unseated
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if seated {
                        for i in &of_voice {
                            cu.remove(i);
                        }
                        if was_waiting {
                            reclaim.extend(of_voice.iter().copied());
                        }
                        // This node's key in the room is seated, read for
                        // the first time since it started: the person's
                        // other nodes take their own key in it (#976).
                        self.rooms_changed.notify_one();
                        // Its name is owed there now, not at the next turn of five
                        // minutes (Agent, 2026-12-24: two people began at the same
                        // moment, and one of them was nameless for 4 min 12 s).
                        self.names_dirty.store(true, std::sync::atomic::Ordering::Relaxed);
                        crate::room_mail::now();
                    } else {
                        cu.extend(of_voice.iter().copied());
                    }
                }
                ids.extend(of_voice.iter().copied());
                voice_ids.push(of_voice);
            }
        }
        // The order the mailbox is told the ids in (`mailbox_ids`): the
        // person's id and the node's key first, then every room id.
        let ordered = mailbox_ids(person_id, node_id, &voice_ids);
        if !reclaim.is_empty() {
            // Ordered as the full list, so the person and the node stay
            // first in this short-lived list too.
            let without: Vec<[u8; 32]> = ordered.iter().filter(|i| !reclaim.contains(*i)).copied().collect();
            let dropped = match self.mesh() {
                Some(m) => {
                    let g = m.handle().await;
                    match g.as_ref() {
                        Some(h) => h.set_identity_recipients(without).map_err(|e| e.to_string()),
                        None => Err("the mesh has no handle yet".to_owned()),
                    }
                }
                None => Err("no mesh runs here".to_owned()),
            };
            match dropped {
                Ok(()) => {
                    // The full set below is sent as a change.
                    self.recipients
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .clear();
                    tracing::info!(
                        keys = reclaim.len(),
                        "rooms: a room key of this node is seated now; its mailbox claim is made again"
                    );
                }
                Err(e) => {
                    // Tried again on the next pass.
                    self.claimed_unseated
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .extend(reclaim.iter().copied());
                    tracing::warn!(error = %e, "rooms: a seated room key's mailbox claim was not made again");
                }
            }
        }
        let changed = {
            let mut cur = self
                .recipients
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if *cur == ids {
                false
            } else {
                cur.clone_from(&ids);
                true
            }
        };
        if changed {
            // The set is remembered as told only once edge took it: a mesh
            // that is not up yet, or a refused set, is told again on the
            // next pass (CIRISServer#962).
            let n = ids.len();
            // The mailbox keeps the first MAILBOX_IDS_KEPT ids of the list
            // and cuts the rest with no refusal (edge `on_local`; its counter
            // `mesh_mail_recipients_truncated`). The person's id and the
            // node's key go first, so a cut takes room ids only, and a list
            // over the bound is said here: mail for the cut rooms does not
            // reach this node until the bound is raised.
            let list = ordered;
            if n > MAILBOX_IDS_KEPT {
                tracing::warn!(
                    recipients = n,
                    kept = MAILBOX_IDS_KEPT,
                    cut = n - MAILBOX_IDS_KEPT,
                    "rooms: this node answers for more keys than the mailbox keeps; mail for the rooms that were cut does not reach it"
                );
                self.note(format!(
                    "the mailbox keeps {MAILBOX_IDS_KEPT} of this node's {n} keys; mail for {} of them does not arrive here",
                    n - MAILBOX_IDS_KEPT
                ));
            }
            let told = match self.mesh() {
                Some(m) => {
                    let g = m.handle().await;
                    match g.as_ref() {
                        Some(h) => h.set_identity_recipients(list).map_err(|e| e.to_string()),
                        None => Err("the mesh has no handle yet".to_owned()),
                    }
                }
                None => Err("no mesh runs here".to_owned()),
            };
            match told {
                Ok(()) => tracing::info!(
                    recipients = n,
                    voices_unreadable = unreadable,
                    "rooms: the mailbox was told which keys this node answers for"
                ),
                Err(e) => {
                    self.recipients
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .clear();
                    tracing::warn!(
                        recipients = n,
                        error = %e,
                        "rooms: the mailbox was NOT told which keys this node answers for; it is told again on the next pass"
                    );
                }
            }
        }
        Ok(())
    }

    async fn put(&self, st: &[u8], what: &str) -> Result<RowId, Refusal> {
        let out = self
            .engine
            .put_edition2_statement(st, None)
            .await
            .map_err(|e| write_failed(what, e))?;
        tracing::debug!(what, outcome = ?out, "rooms: statement put");
        if !matches!(
            out,
            ciris_persist::federation::edition2::ingest::StatementOutcome::Row { .. }
                | ciris_persist::federation::edition2::ingest::StatementOutcome::KeyPlane { .. }
        ) {
            self.note(format!("{what}: the door answered {out:?}"));
        }
        self.wake().await;
        RowId::of_statement(st).ok_or_else(|| write_failed(what, "no row id"))
    }

    /// Wake this node's edge links: a row was written straight to the store
    /// (rev 10: every local write is followed by this, so a link re-reads
    /// the feed now, not at its next repeating pass).
    pub(crate) async fn wake(&self) {
        self.group_seats.changed.notify_one();
        if let Some(m) = self.mesh() {
            m.store_changed().await;
        }
    }

    /// [`Self::sign_put`] for a draft whose blind members persist minted as
    /// disclosures (62.0.3, CC 2.6.1.10: `content_row`, `content_edit`,
    /// `file_row`). The statement is put PRESENTING its set in `sd_claims`, so
    /// the statement door keeps the set on the bytes plane
    /// (`Presenter::Local`). Putting the bare draft (it derefs to `Draft`)
    /// would drop the blinded words for good.
    async fn sign_put_blind(
        &self,
        w: &Writer,
        d: &ciris_persist::federation::erasable::BlindDraft,
        what: &str,
    ) -> Result<RowId, Refusal> {
        let st = w.sign_blind(d).await.map_err(|e| write_failed(what, e))?;
        self.put(&st, what).await
    }

    async fn sign_put(&self, w: &Writer, d: &Draft, what: &str) -> Result<(RowId, Vec<u8>), Refusal> {
        let st = w.sign(d).await.map_err(|e| write_failed(what, e))?;
        let id = self.put(&st, what).await?;
        Ok((id, st))
    }

    // ─── Reads ──────────────────────────────────────────────────────────────

    /// The room as persist's seat lane reads it, or `None` when no founding
    /// row is held. It is a function of the held statements alone, so it is
    /// read again only when one changed: the room list, the mail pass and the
    /// calls ask for the same rooms every few seconds, and each reading
    /// gathers and concludes the room's whole past.
    pub async fn view(&self, group: &str) -> Result<Option<RoomView>, Refusal> {
        let dir = self.engine.federation_directory();
        self.views.get(dir.as_ref(), group, self.read_view(group)).await
    }

    async fn read_view(&self, group: &str) -> Result<Option<RoomView>, Refusal> {
        let Some(gid) = seats::group_id32(group) else {
            return Ok(None);
        };
        let dir = self.engine.federation_directory();
        let gv = match seats::group_view(dir.as_ref(), &gid).await {
            Ok(v) => v,
            Err(seats::AskError::NoRoom) => return Ok(None),
            Err(e) => {
                return Err(said(
                    503,
                    "community.undecided", "The room has no member list yet.",
                    format!("persist seats::group_view({group}): {e}"),
                ))
            }
        };
        let founding = first_statement(&self.engine, &gv.room).await?;
        let fpay = founding
            .as_deref()
            .and_then(|b| rows::decode_statement(b).ok())
            .map(|r| r.payload);
        let private = fpay
            .as_ref()
            .and_then(|p| text_of(p, "membership"))
            .as_deref()
            == Some("private");
        let founded_at_ms = fpay
            .as_ref()
            .and_then(|p| p.get_text("founded_at").and_then(Value::as_u64))
            .unwrap_or(0);
        // What the first version states about itself, and when (CC 3.2: the
        // chat with a person is the room of two whose first version states the
        // latest `asserted_at`).
        let of_two = fpay
            .as_ref()
            .and_then(|p| text_of(p, "cohort_subkind"))
            .as_deref()
            == Some(PAIR_SUBKIND);
        let asserted_at_ms = fpay
            .as_ref()
            .and_then(|p| p.get_text("asserted_at").and_then(Value::as_u64))
            .unwrap_or(founded_at_ms);
        let duty_holders: BTreeMap<String, Vec<String>> = fpay
            .as_ref()
            .and_then(|p| p.get_text("duty_holders"))
            .and_then(Value::as_map)
            .map(|m| {
                m.iter()
                    .filter_map(|(k, v)| {
                        Some((
                            k.as_text()?.to_owned(),
                            v.as_array()?
                                .iter()
                                .filter_map(|x| x.as_text().map(str::to_owned))
                                .collect(),
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default();
        Ok(Some(RoomView {
            group: group.to_owned(),
            founding: gv.room,
            name: gv.name,
            private,
            founders: gv.founders.into_iter().collect(),
            consensus_protocol: gv.consensus_protocol,
            roster: gv.roster.into_iter().collect(),
            founded_at_ms,
            asserted_at_ms,
            of_two,
            duty_holders,
        }))
    }

    async fn head(&self, group: &str) -> Result<Digest32, Refusal> {
        self.heads(group).await.map(|(head, _)| head)
    }

    /// The room's roster head, and its other heads where it has more than one
    /// (two changes counted over one head at the same moment). A counted change
    /// names them all and is the one head after it (`Change::further_heads`,
    /// persist 63.7.0; #1124).
    async fn heads(&self, group: &str) -> Result<(Digest32, Vec<Digest32>), Refusal> {
        let gid = seats::group_id32(group)
            .ok_or_else(|| Refusal::new(404, "community.not_found", group.to_owned()))?;
        let dir = self.engine.federation_directory();
        let h = seats::roster_heads(dir.as_ref(), &gid).await.map_err(|e| {
            said(
                503,
                "community.undecided", "The room has no member list yet.",
                format!("persist seats::roster_heads({group}): {e}"),
            )
        })?;
        let mut heads = h.heads.into_iter().map(|r| r.0);
        let first = heads
            .next()
            .ok_or_else(|| said(503, "community.undecided", "The room has no member list yet.", "the room has no roster head"))?;
        Ok((first, heads.collect()))
    }

    /// The key that speaks for `person` in `room`: the person in a public
    /// room, the person's room key (a voice held here) in a private one.
    pub async fn speaker(&self, room: &RoomView, person: &str) -> Result<Option<String>, Refusal> {
        if !room.private {
            return Ok(Some(person.to_owned()));
        }
        match self
            .voices()
            .await?
            .get(&room.group)
            .await
            .map_err(store)?
            .filter(|v| v.person == person)
        {
            Some(v) => Ok(Some(v.iss().await.map_err(store)?)),
            None => Ok(None),
        }
    }

    /// Whether `person` accepted an invitation to the private room `group`
    /// and the seat has not concluded on this node yet (CIRISServer#960): a
    /// room key of the person's is held for the room, the accepted invitation
    /// is kept, and the key is not on the roster this node reads. The
    /// accepted invitation is dropped once the seat is read here, so a member
    /// removed later is not answered "seating".
    pub async fn seating(&self, group: &str, person: &str) -> Result<bool, Refusal> {
        let voices = self.voices().await?;
        let Some(v) = voices.get(group).await.map_err(store)?.filter(|v| v.person == person) else {
            return Ok(false);
        };
        if voices.accepted(group).await.map_err(store)?.is_none() {
            return Ok(false);
        }
        // A seat is pending only while the invitation and its answer live
        // (`INVITE_TTL_S`): past that nothing in flight can seat this key,
        // and the person is told the room is not theirs (they ask to be
        // invited again) instead of "still being added" for ever.
        let life_ms = u64::from(INVITE_TTL_S) * 1000;
        match voices.accepted_at(group).await.map_err(store)? {
            Some(at) if now_ms().saturating_sub(at) > life_ms => {
                if let Err(e) = voices.drop_accepted(group).await {
                    tracing::debug!(error = %e, room = %group, "rooms: an ended acceptance is not dropped");
                }
                tracing::info!(room = %group, accepted_at_ms = at, "rooms: an accepted invitation's life ended with no seat; the seat is no longer pending");
                return Ok(false);
            }
            Some(_) => {}
            // Kept by a build before 0.6.7: its life starts now.
            None => {
                let _ = voices.put_accepted_at(group, now_ms()).await;
            }
        }
        let key = v.writer().await.map_err(store)?.pen.iss;
        // A held removal or resignation of this key ends the matter: the
        // person left or was removed, and is not "still being added".
        if let Ok(ends) = self.held_ends().await {
            if ends.iter().any(|(_, g, member)| g == group && *member == key) {
                if let Err(e) = voices.drop_accepted(group).await {
                    tracing::debug!(error = %e, room = %group, "rooms: the accepted invitation of an ended seat is not dropped");
                }
                return Ok(false);
            }
        }
        let seated = match self.view(group).await {
            Ok(Some(room)) => room.roster.contains(&key),
            // No room rows, or a member list persist cannot decide yet: the
            // seat has not been read here.
            Ok(None) | Err(_) => false,
        };
        if seated {
            if let Err(e) = voices.drop_accepted(group).await {
                tracing::debug!(error = %e, room = %group, "rooms: the accepted invitation of a seated room key is not dropped");
            }
            tracing::info!(room = %group, key = %key, "rooms: this node's room key is seated; the accepted invitation is settled");
        }
        Ok(!seated)
    }

    /// How `person`'s membership of `group` ended, by a row this node holds
    /// about its own key in the room: `"left"` (their own resignation) or
    /// `"removed"` (the room's removal). `None`: no such row is held (never a
    /// member here, or still one).
    pub async fn ended_how(&self, group: &str, person: &str) -> Option<&'static str> {
        let voices = self.voices().await.ok()?;
        let v = voices.get(group).await.ok()??;
        if v.person != person {
            return None;
        }
        let key = v.writer().await.ok()?.pen.iss;
        let mut how = None;
        for dimension in [RESIGNATION_DIMENSION, REMOVAL_DIMENSION] {
            let Ok(held) = self.held_in(group, dimension).await else { continue };
            for h in &held {
                if text_of(&h.row.payload, "dimension").as_deref() == Some(dimension)
                    && text_of(&h.row.payload, "member").as_deref() == Some(key.as_str())
                {
                    how = Some(if dimension == RESIGNATION_DIMENSION { "left" } else { "removed" });
                }
            }
        }
        how
    }

    /// The rooms `person` is seated in, by persist (public: the person;
    /// private: the person's room keys held here).
    pub async fn rooms_of(&self, person: &str) -> Result<Vec<RoomView>, Refusal> {
        Ok(self.seated_rooms(person).await?.into_iter().map(|(room, _)| room).collect())
    }

    /// [`Self::rooms_of`], each room with the key that speaks for `person` in
    /// it ([`Self::speaker`]).
    pub(crate) async fn seated_rooms(&self, person: &str) -> Result<Vec<(RoomView, String)>, Refusal> {
        let dir = self.engine.federation_directory();
        let mut groups: BTreeSet<String> = BTreeSet::new();
        match crate::shared_read::public_rooms_of(dir.as_ref(), person).await {
            Ok(r) => groups.extend(r.iter().cloned()),
            Err(e) => tracing::debug!(error = %e, "rooms: rooms_of(person) undecided"),
        }
        let mut voices: BTreeMap<String, Voice> = BTreeMap::new();
        for v in self.voices().await?.all().await.map_err(store)? {
            if v.person == person {
                groups.insert(v.group.clone());
                voices.insert(v.group.clone(), v);
            }
        }
        let mut out = Vec::new();
        for g in groups {
            // A room left on this device is gone from its list at once,
            // whether or not its resignation is signed yet (CIRISServer#1071).
            if self.left_here(&g, person).await {
                continue;
            }
            if let Some(view) = self.view(&g).await? {
                let me = if view.private {
                    match voices.get(&g) {
                        Some(v) => v.iss().await.map_err(store)?,
                        None => continue,
                    }
                } else {
                    person.to_owned()
                };
                if view.roster.contains(&me) {
                    out.push((view, me));
                }
            }
        }
        Ok(out)
    }

    // ─── Found ──────────────────────────────────────────────────────────────

    /// Open public rooms on this host. FOR TESTS: the code of public rooms
    /// stays built and tested while nobody can use one. No setting, no route
    /// and nothing in `src/` calls this.
    pub fn public_rooms_for_tests(&self) {
        self.public_rooms.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// `Err` when the act is about a public room and those are off. Asked
    /// where a public room begins for somebody: founding one, inviting into
    /// one, accepting an invitation to one. Reading, leaving and declining
    /// are never refused by it.
    fn public_rooms_gate(&self, private: bool, act: &'static str) -> Result<(), Refusal> {
        if private || self.public_rooms.load(std::sync::atomic::Ordering::SeqCst) {
            return Ok(());
        }
        Err(said(403, "community.public_rooms_off", "Public rooms aren't available yet. You can use a private room instead.", act))
    }

    /// Found a room. `person` is the caller's pen. A private room's founder is
    /// a fresh room key of the person's.
    pub async fn found(&self, person: &Writer, name: &str, private: bool) -> Result<RoomView, Refusal> {
        self.found_with(person, name, private, None).await
    }

    /// [`Self::found`]; with `pair`, a private room of two with that person,
    /// written down as theirs before any of its rows exists
    /// ([`Self::found_for_pair`]).
    async fn found_with(&self, person: &Writer, name: &str, private: bool, pair: Option<&str>) -> Result<RoomView, Refusal> {
        self.public_rooms_gate(private, "found a public room")?;
        let mut at = now_ms();
        if let Some(other) = pair {
            // Dated after every room of the two that is held here: the one
            // founded last is the chat (`one_chat`), and a clock that is
            // behind must not found a room that is never chosen.
            let held = self.pair(person.iss(), other).await?;
            if let Some(last) = held.rooms.iter().filter_map(|r| r.facts.founded_at_ms).max() {
                at = at.max(last.saturating_add(1));
            }
        }
        let nonce = rand32().map_err(store)?;
        let group = if private {
            let (voice, w) = self.new_voice_of(person.iss(), None, at, &nonce, None, pair).await?;
            let head = voice.head().map_err(store)?;
            let founders = [Founder {
                key: w.iss().to_owned(),
                role: Some("founder".into()),
            }];
            let holders: [&str; 1] = [w.iss()];
            let duties: [(&str, &[&str]); 1] = [(FOUNDING_DUTY, &holders)];
            let f = pr::found_room(
                &w.pen,
                &Founding {
                    kind: GroupKind::Community,
                    name,
                    founders: &founders,
                    duty_holders: &duties,
                    consensus_protocol: CONSENSUS,
                    founded_at_ms: at,
                    nonce: &nonce,
                    membership: Some("private"),
                    cites: &[head],
                    voice: Some(&head),
                },
            )
            .map_err(|e| write_failed("found_room", e))?;
            // CC 3.2 (2026-12-23): a room of two says so in its first version,
            // the only one that is read for it, so that every device tells it
            // from a group with two members. Persist's producer has no input
            // for the member yet; its table admits it.
            let draft = if pair.is_some() {
                states_a_pair(&w.pen, &f.group, &f.draft).map_err(|e| write_failed("found_room", e))?
            } else {
                f.draft
            };
            if f.group != voice.group {
                return Err(write_failed(
                    "found_room",
                    format!("the group derived ({}) is not the one the room key names ({})", f.group, voice.group),
                ));
            }
            self.sign_put(&w, &draft, "found_room (private)").await?;
            // The founder's room key owns this node in-room (rev 10): the
            // row that places the room's rows on this node for the others.
            if let Err(r) = self.ensure_in_room_binding(&voice).await {
                self.note(format!("in-room owner binding of the founder's node not written: {r}"));
            }
            f.group
        } else {
            // A public room lists its founder by the founder's own key's
            // signature (persist 63.1 `found_room`): a person's later device
            // signs as the person with another key, and is refused here by
            // name rather than by the producer's InvalidArgument.
            if identity_ref(&person.pen.kid) != person.pen.iss {
                return Err(said(
                    403,
                    "community.founder_needs_first_key",
                    "A public room is started from your first device. Start it there, or ask someone to start it and invite you.",
                    format!("found_room (public): {} signs with the later key {}", person.pen.iss, identity_ref(&person.pen.kid)),
                ));
            }
            let founders = [Founder {
                key: person.iss().to_owned(),
                role: Some("founder".into()),
            }];
            let holders: [&str; 1] = [person.iss()];
            let duties: [(&str, &[&str]); 1] = [(FOUNDING_DUTY, &holders)];
            let f = pr::found_room(
                &person.pen,
                &Founding {
                    kind: GroupKind::Community,
                    name,
                    founders: &founders,
                    duty_holders: &duties,
                    consensus_protocol: CONSENSUS,
                    founded_at_ms: at,
                    nonce: &nonce,
                    membership: Some("public"),
                    cites: &[],
                    voice: None,
                },
            )
            .map_err(|e| write_failed("found_room", e))?;
            self.sign_put(person, &f.draft, "found_room (public)").await?;
            f.group
        };
        self.answer_for(person.iss()).await?;
        self.view(&group)
            .await?
            .ok_or_else(|| store(format!("the room {group} was written and is not read back")))
    }

    /// Mint a room key for `person` in a room: its record (`key:record` with
    /// `room`, `kem_xwing_pubkey`, the seat commitment) is signed by the key
    /// and put. For a FOUNDER the room is not known until the key is: `group`
    /// `None` derives it from the key, `at` and `nonce` as the founding will.
    async fn new_voice_for(
        &self,
        person: &str,
        group: Option<&str>,
        at: u64,
        nonce: &[u8; 32],
    ) -> Result<(Voice, Writer), Refusal> {
        self.new_voice_of(person, group, at, nonce, None, None).await
    }

    /// [`Self::new_voice_for`], and when `of_voice` names an existing voice
    /// of the person in the room, the new key is a FURTHER key of that voice
    /// (a person's later device, CC 3.3.6.4: "each device holds its own room
    /// key in the person's voice"): its record names the voice. `pair`: the
    /// other person of a room of two being founded.
    async fn new_voice_of(
        &self,
        person: &str,
        group: Option<&str>,
        at: u64,
        nonce: &[u8; 32],
        of_voice: Option<&str>,
        pair: Option<&str>,
    ) -> Result<(Voice, Writer), Refusal> {
        let (ed, pqc, xw, seat_nonce) = (
            rand32().map_err(store)?,
            rand32().map_err(store)?,
            rand32().map_err(store)?,
            rand32().map_err(store)?,
        );
        let mut v = Voice {
            group: String::new(),
            person: person.to_owned(),
            ed_seed: hex::encode(ed),
            pqc_seed: hex::encode(pqc),
            xwing_seed: hex::encode(xw),
            nonce: hex::encode(seat_nonce),
            record_row: String::new(),
            record_statement: String::new(),
            of_voice: of_voice.map(str::to_owned),
        };
        let w = v.writer().await.map_err(store)?;
        let group = match group {
            Some(g) => g.to_owned(),
            None => ciris_persist::federation::edition2::group_id::derive_group_id(
                "community",
                &[w.iss()],
                at,
                nonce,
            ),
        };
        v.group = group.clone();
        if let Some(other) = pair {
            // BEFORE the first row that names the room: work that ends between
            // here and the founding leaves a pair naming a room that is not
            // there (read as none), never a room no pair names (0.7.7).
            self.voices().await?.note_pair_room(&group, other).await.map_err(store)?;
        }
        let commitment = ciris_verify_core::edition2::room::seat_commitment(
            &group,
            &w.pen.kid,
            person,
            &seat_nonce,
        )
        .map_err(|e| write_failed("seat_commitment", format!("{e:?}")))?;
        let vs = v.signer().map_err(store)?;
        let key = ciris_persist::federation::edition2::produce::composite_public_key(&vs)
            .await
            .map_err(|e| store(format!("room key: {e}")))?;
        let kem = v.kem_pub().map_err(store)?;
        let d = pr::key_record(&KeyRecord {
            key: &key,
            identity_types: &["user"],
            asserted_at_ms: at,
            valid_until_ms: None,
            evidence: None,
            room: Some(RoomKeyFacts {
                room: &group,
                // Every room this node makes is a community (its id is derived
                // with the "community" kind above).
                kind: GroupKind::Community,
                kem_xwing_pubkey: &kem,
                seat_commitment: &commitment,
                voice: of_voice,
            }),
            // A voice's FIRST room key is its own voice: `iss` is the key's
            // own identity reference (a further key of the voice would name
            // the voice in `RoomKeyFacts.voice`, which takes precedence).
            issuer: None,
        })
        .map_err(|e| write_failed("key_record (room key)", e))?;
        let (row, st) = self.sign_put(&w, &d, "key_record (room key)").await?;
        v.record_row = row_hex(&row);
        v.record_statement = hex::encode(&st);
        self.voices().await?.put(&v).await.map_err(store)?;
        Ok((v, w))
    }

    // ─── A person's later device in the person's rooms (CIRISServer#949) ───

    /// The private rooms `person` holds a voice in on this node, with the
    /// voice's identity reference: what a later device of the person needs to
    /// take its own key in each. Sent device to device, never as a signed
    /// row (CC 3.1.3.2: a signed tie of a room key to a person makes the
    /// person's room history provable).
    pub async fn person_room_voices(&self, person: &str) -> Result<Vec<(String, String)>, Refusal> {
        let mut out = Vec::new();
        for v in self.voices().await?.all().await.map_err(store)? {
            if v.person != person || v.group.is_empty() {
                continue;
            }
            let w = v.writer().await.map_err(store)?;
            // Only a room this node's key is SEATED in (CIRISServer#976: the
            // list is asked for at any time, not only at a join). A key
            // still waiting on its invitation has no voice to place a
            // further key in, and a device's own key not yet concluded is
            // not a seat. The asker comes back for the room once it is.
            let seated = matches!(self.view(&v.group).await, Ok(Some(room)) if room.roster.contains(&w.pen.iss));
            if !seated || self.device_room_key(&v.group).await? == DeviceRoomKey::Pending {
                continue;
            }
            out.push((v.group.clone(), w.iss().to_owned()));
        }
        out.sort();
        out.dedup();
        Ok(out)
    }

    /// What this node holds in `room`: nothing, a further key of the
    /// person's voice that is not concluded yet (minted, its placement not
    /// cosigned and bound here), or a key that stands.
    pub async fn device_room_key(&self, room: &str) -> Result<DeviceRoomKey, Refusal> {
        let voices = self.voices().await?;
        Ok(match voices.get(room).await.map_err(store)? {
            None => DeviceRoomKey::None,
            Some(v) if v.of_voice.is_some() && voices.in_room(room).await.map_err(store)?.is_none() => {
                DeviceRoomKey::Pending
            }
            Some(_) => DeviceRoomKey::Held,
        })
    }

    /// Sign `draft` with `w`, one of this device's pens, and keep it.
    pub(crate) async fn sign_put_with(&self, w: &Writer, draft: &Draft, what: &str) -> Result<RowId, Refusal> {
        Ok(self.sign_put(w, draft, what).await?.0)
    }

    /// This device's own key as a writer: its pen's `iss` is the key's own
    /// identity reference.
    pub(crate) async fn device_writer(&self, person: &str) -> Result<Writer, Refusal> {
        let signer = self.device_key(person).await?;
        Writer::of(signer).await.map_err(store)
    }

    /// **A removal of this device's key landed** (CC 3.3.6.4: a device
    /// taken off a person's list comes back with a new key). The kept key is
    /// retired, persist is told the device keys again, and the person's next
    /// use here (an add-device join) mints a fresh key. The person whose key
    /// it was, when it was kept here.
    pub async fn retire_device_key(&self, key: &str) -> Result<Option<String>, Refusal> {
        let person = self.voices().await?.retire_device(key).await.map_err(store)?;
        if let Some(p) = &person {
            tracing::warn!(person = %p, key, "device keys: this device's key was removed from the person's list; it is retired here, and the next add-device mints a new one");
            self.report_device_keys().await;
        }
        Ok(person)
    }

    /// The key of `person`'s list this device speaks with: its device key where
    /// one was minted, else the person's first key where that lives here. Never
    /// mints one.
    pub async fn own_device_key(&self, person: &str) -> Result<Option<String>, Refusal> {
        let voices = self.voices().await?;
        if voices.has_device(person).await.map_err(store)? {
            return self.device_key_of(person).await.map(Some);
        }
        Ok(voices.flag(&one_key::first_here(person)).await.map_err(store)?.then(|| person.to_owned()))
    }

    /// Resolves when this node's key in a room is next read as seated.
    pub async fn rooms_changed(&self) {
        self.rooms_changed.notified().await;
    }

    /// Resolves when the person's other devices are to be asked for their
    /// rooms at once ([`Self::ask_own_devices_now`]).
    pub(crate) async fn own_devices_to_be_asked(&self) {
        self.ask_own_devices.notified().await;
    }

    /// A contact was recorded on this device that it is not addressed to yet:
    /// the catch-up addresses it now, not at its next timed pass. Until it
    /// does, the contact's node does not serve this device the rows that say
    /// who the contact is.
    pub(crate) fn contact_came(&self) {
        self.contact_came.notify_one();
    }

    /// Resolves when a contact is to be addressed ([`Self::contact_came`]).
    pub(crate) async fn contact_to_address(&self) {
        self.contact_came.notified().await;
    }

    /// This node's route to `node` (edge's read of the store): its
    /// destination, when a usable route is held.
    pub async fn route_to(&self, node: &str) -> Option<[u8; 16]> {
        match self.mesh()?.route_of(node).await {
            Ok(ciris_edge::store_port::RouteAnswer::Usable { route, .. }) => Some(route.destination_hash),
            _ => None,
        }
    }

    /// The later device's side, step 1: mint this device's own room key in
    /// `room` as a further key of the person's voice `voice_iss`; answers the
    /// key's `key:record` statement for the first device to place. The key is
    /// kept, and becomes this node's voice in the room at step 3.
    pub async fn mint_device_room_key(&self, person: &str, room: &str, voice_iss: &str) -> Result<Vec<u8>, Refusal> {
        if let Some(v) = self.voices().await?.get(room).await.map_err(store)? {
            return hex::decode(&v.record_statement).map_err(store);
        }
        let (v, _) = self.new_voice_of(person, Some(room), now_ms(), &[0; 32], Some(voice_iss), None).await?;
        hex::decode(&v.record_statement).map_err(store)
    }

    /// The first device's side, step 2: place the later device's room key
    /// `record` in this node's voice in `room`: an `identity:occurrence`
    /// (identity = the voice, occurrence = the new key) signed by this
    /// node's room key; the new key cosigns at step 3. Answers the statement.
    pub async fn place_device_room_key(&self, room: &str, record: &[u8]) -> Result<Vec<u8>, Refusal> {
        use ciris_persist::ask::produce::{Occurrence, OccurrenceKind};
        let v = self
            .voices()
            .await?
            .get(room)
            .await
            .map_err(store)?
            .ok_or_else(|| Refusal::new(404, "community.not_found", room.to_owned()))?;
        let w = v.writer().await.map_err(store)?;
        self.admit_carried(record, "a later device's room key record").await;
        let new_kid = rows::decode_statement(record).map_err(|e| store(format!("room key record: {e}")))?.kid;
        let record_row = RowId::of_statement(record).ok_or_else(|| store("the room key record is no row"))?;
        let new_key = identity_ref(&new_kid);
        let dir = self.engine.federation_directory();
        let heads = ciris_persist::federation::edition2::occurrence::current_roster_heads(dir.as_ref(), w.iss())
            .await
            .ok()
            .flatten();
        let (head, further) = match heads {
            Some((h, f)) => (h.0, f.into_iter().map(|r| r.0).collect::<Vec<_>>()),
            None => (v.head().map_err(store)?, Vec::new()),
        };
        let d = pr::occurrence(
            &w.pen,
            &Occurrence {
                kind: OccurrenceKind::DeviceUnderPerson { bound_key_types: &["user"] },
                identity_key_id: w.iss(),
                occurrence_key_id: &new_key,
                device_class: DEVICE_CLASS,
                asserted_at_ms: now_ms(),
                valid_until_ms: None,
                hardware_attestation: None,
                encryption_pubkeys: None,
                transport: None,
                dial_hints: &[],
                head: &head,
                further_heads: &further,
                // The new key's own record (persist's later_device witness).
                cites: &[record_row.0],
                room_binding_xwing_pubkey: None,
                at: ciris_persist::ask::produce::BindingScope::Community(room),
                for_key_id: None,
            },
        )
        .map_err(|e| write_failed("identity:occurrence (a further room key of the voice)", e))?;
        let (_, st) = self.sign_put(&w, &d, "identity:occurrence (a further room key of the voice)").await?;
        Ok(st)
    }

    /// **The rows that prove this node's room key in `room`** (persist
    /// 62.8.0: a statement reads only once its signer is proven a key of
    /// its `iss`): the `key:record` of the voice's first key and, where this
    /// node's key is a further key of the voice, its own record and the
    /// occurrence that binds it. A device of the person that is taking its
    /// own key in the room is not in the room's audience yet, so nothing
    /// else brings it these; without them the placement this node signs is
    /// no voice there, and the new key's binding never concludes (harness
    /// 12-12 on the 62.8.0 candidate). Bounded.
    pub async fn voice_proofs(&self, room: &str) -> Vec<Vec<u8>> {
        let Ok(voices) = self.voices().await else { return Vec::new() };
        let Ok(Some(v)) = voices.get(room).await else { return Vec::new() };
        let Ok(w) = v.writer().await else { return Vec::new() };
        let voice = w.iss().to_owned();
        let own = identity_ref(&w.pen.kid);
        let dir = self.engine.federation_directory();
        let mut out: Vec<Vec<u8>> = Vec::new();
        let mut seen: BTreeSet<[u8; 32]> = BTreeSet::new();
        let mut subjects = vec![voice];
        if !subjects.contains(&own) {
            subjects.push(own);
        }
        for subject in subjects {
            let Ok(ids) = rows::rows_about(dir.as_ref(), &subject).await else { continue };
            for id in ids.into_iter().take(400) {
                let Ok(sts) = dir.edition2_voices(&id).await else { continue };
                for st in sts {
                    let Ok(r) = rows::decode_statement(&st) else { continue };
                    let proof = r.family == "key:record"
                        || r.family == ciris_persist::federation::edition2::occurrence::OCCURRENCE_FAMILY;
                    if proof && seen.insert(r.statement_id) && out.len() < 16 {
                        out.push(st);
                    }
                }
            }
        }
        out
    }

    /// A proof row handed over by another device of the person
    /// ([`Self::voice_proofs`]): through the door like any carried row.
    pub async fn take_voice_proof(&self, st: &[u8]) {
        self.admit_carried(st, "a row proving the person's room key (from their other device)").await;
    }

    /// The later device's side, step 3: admit the first device's placement,
    /// cosign it with this device's room key, and bind this node in the room
    /// by that key (the binding that puts this node in the room's audience).
    pub async fn finish_device_room_key(&self, room: &str, placement: &[u8]) -> Result<Vec<Vec<u8>>, Refusal> {
        let v = self
            .voices()
            .await?
            .get(room)
            .await
            .map_err(store)?
            .ok_or_else(|| Refusal::new(404, "community.not_found", room.to_owned()))?;
        let w = v.writer().await.map_err(store)?;
        self.admit_carried(placement, "the first device's placement of this room key").await;
        // The new key's OWN voice over its placement, its proof of possession
        // (CC 3.3.6): signed AS ITSELF (`iss` = this key), as a person's
        // device signs its own occurrence. Until 0.6.10 this cosign said
        // `iss` = the voice, which a key cannot say before the placement
        // binds it: persist 62.8.0 reads a statement only from a key proven
        // to be its `iss`'s, and that shape proved itself by itself.
        let own = Writer::of(v.signer().map_err(store)?).await.map_err(store)?;
        let d = pr::further_voice(placement, &own.pen).map_err(|e| write_failed("room key placement (cosign)", e))?;
        let (_, cosign) = self.sign_put(&own, &d, "room key placement (cosign)").await?;
        let binding = self.ensure_in_room_binding(&v).await?;
        self.wake().await;
        // Carried back to the first device: this node holds none of the
        // room's rows yet, so it cannot offer these by replication; the
        // first device admits them and its audience then includes this node.
        let mut out = vec![cosign];
        out.extend(binding);
        Ok(out)
    }

    /// The first device's side, step 4: admit what the later device carried
    /// back (its cosign of the placement and its in-room owner binding).
    pub async fn admit_device_room_key(&self, statements: &[Vec<u8>]) -> usize {
        let mut n = 0;
        for st in statements {
            if self.admit_carried(st, "a later device's room key statements").await.is_some() {
                n += 1;
            }
            self.note_in_room_binding(st);
        }
        self.sync_bindings().await;
        self.wake().await;
        n
    }

    // ─── Content ────────────────────────────────────────────────────────────

    /// The writer of `person` in `room`: the person (public) or their voice
    /// (private), and the room voice.
    async fn writer_in<'a>(
        &self,
        room: &RoomView,
        person: &'a Writer,
    ) -> Result<(Writer, Option<Voice>), Refusal> {
        if !room.private {
            if !room.roster.contains(&person.pen.iss) {
                return Err(not_a_member(&room.group));
            }
            return Ok((person.clone(), None));
        }
        let v = self
            .voices()
            .await?
            .get(&room.group)
            .await
            .map_err(store)?
            .filter(|v| v.person == person.pen.iss)
            .ok_or_else(|| not_a_member(&room.group))?;
        let w = v.writer().await.map_err(store)?;
        if !room.roster.contains(&w.pen.iss) {
            return Err(not_a_member(&room.group));
        }
        Ok((w, Some(v)))
    }

    /// The name a key this device makes for the room goes under (persist 63.9.0,
    /// `RoomGrants::mint_as`; CC 3.3.2): the voice's, while the voice's first key is
    /// live in the room, and this device's own once that one is off. What is made
    /// under a name that is off reaches nobody.
    pub(super) async fn mints_as(&self, group: &str, w: &Writer) -> String {
        use ciris_persist::ask::key_grants as kg;
        let (iss, key) = (w.iss().to_owned(), identity_ref(&w.pen.kid));
        if iss == key {
            return iss;
        }
        let dir = self.engine.federation_directory();
        match kg::grantable_all(dir.as_ref(), group, &[], kg::GrantSigner { voice: &iss, key: &key }).await {
            Ok(a) if a.signer_seated && !a.mint_as.is_empty() => a.mint_as,
            _ => iss,
        }
    }

    /// Mint before the first sealed write (or after a removal) and grant the
    /// new key to every other key of the wrap set. Returns the recipients
    /// excluded (no `kem_xwing_pubkey` held for them).
    async fn ensure_mint(&self, room: &RoomView, w: &Writer, voice: &Voice) -> Result<Vec<String>, Refusal> {
        // A member who left since the last write here: the keys close first,
        // so this write mints an epoch they are not granted (#1071).
        self.close_ends_before_write(room, voice).await;
        // And where this voice's key does not cover a removal, or none of its
        // grants concluded.
        self.close_a_key_that_reaches_nobody_new(room, voice).await;
        let rid = RoomId(room.group.clone());
        let mut minter = self.writes_as(&room.group, w).await;
        let current = {
            let g = self.keys().await?;
            g.k().ensure_loaded(&rid).await.map_err(keys_err)?;
            g.k().current_key(&rid, &minter)
        };
        if current.is_some() {
            return Ok(Vec::new());
        }
        // The voice's key may be held as a grant that is not installed yet. A
        // grant concludes only once the rows that seat this voice and this key
        // are held; a pass that runs before the last of them (`on_admitted`)
        // installs nothing and does not come back to it. Only a read of the
        // messages or a further grant did (harness 12-16,
        // add_device_then_contact: a device that only posted was refused for
        // three minutes over a grant it held).
        self.install_grants(room, voice).await?;
        {
            let g = self.keys().await?;
            if g.k().current_key(&rid, &minter).is_some() {
                tracing::info!(room = %room.group, "rooms: the voice's room key was held as a grant; installed for this write");
                return Ok(Vec::new());
            }
        }
        // ONE KEY OF A VOICE MINTS. An epoch is named (the minting voice,
        // its number), and two keys of one voice (a person's two devices)
        // that each mint "epoch 1" make two different keys under one name:
        // the other members are granted one and cannot open what the other
        // device seals (harness 12-12: the contact read neither device of
        // the person). So a further key of a voice (a later device's own
        // room key) waits for the voice's key from the voice's first key,
        // which reaches it by `grant_held`. With the first key off, every key of
        // the voice mints under its own name and waits for nobody. And so does
        // this one where the first device gives none in time (#1178).
        if voice.of_voice.is_some() && minter == w.iss() {
            let own = identity_ref(&w.pen.kid);
            let first_live = self.wrap_set(&room.group).await?.iter().any(|t| t.key != own && t.key == minter);
            let given_up = first_live && self.wrap_set(&room.group).await?.iter().any(|t| t.key == own) && self.first_device_given_up(room, &minter).await;
            if given_up {
                minter = own;
            } else if first_live {
                return Err(said(
                    409,
                    "community.seating",
                    "You're still being added to this room. Try again in a moment.",
                    format!(
                        "this device's key in {} waits for its voice's room key from the person's other device (it does not mint a second key under the voice's name)",
                        room.group
                    ),
                ));
            }
        }
        let at = now_ms();
        // The number: one more than the greatest this device's key store holds,
        // and than any its voice's grant rows name. The rows count for a home
        // that was put back from an older copy: two keys under one number read
        // as one, and somebody could not open what is sealed.
        let by_rows = self.newest_epoch_by_rows(room, w, &minter).await;
        let (name, handle) = {
            let g = self.keys().await?;
            let e = g.k().next_epoch(&rid, &minter).max(by_rows.map_or(1, |n| n.saturating_add(1)));
            g.k().mint(&rid, &minter, e, at).await.map_err(keys_err)?
        };
        tracing::info!(room = %room.group, epoch = name.epoch, own_name = minter != w.iss(), "rooms: minted an epoch key");
        self.grant_held(room, w, voice, &[(name, handle)]).await.map(|(without, _)| without)
    }

    /// [`Self::ensure_mint`] for somebody who writes: waits a little for the key of
    /// the person's first device, and for this one's own after that.
    async fn ensure_mint_to_write(&self, room: &RoomView, w: &Writer, voice: &Voice) -> Result<Vec<String>, Refusal> {
        let began = std::time::Instant::now();
        loop {
            match self.ensure_mint(room, w, voice).await {
                Err(r) if r.reason == "community.seating" && began.elapsed() < own_name::A_MESSAGE_WAITS => {
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                }
                done => return done,
            }
        }
    }

    /// Grant each mint of `held` to every key of the room that may have it now
    /// and does not: one `key_grant:epoch:v1` row each. Persist answers for all
    /// of them in one reading of the room (`key_grants::grantable_all`):
    /// - a mint of THIS voice: while it is open, every key it has not reached;
    ///   once it is closed, only further keys of a voice that holds it (CC
    ///   4.4.3.16: a new member gets "no earlier epoch's");
    /// - a mint of ANOTHER voice: only further keys of this voice, so that a
    ///   person's new device reads the room while the others are away.
    ///
    /// Until 0.7.9 every mint was asked about on its own, and each question
    /// read the room's whole roster: a room of six took minutes (#1121).
    ///
    /// The answer: the keys whose record states no key to wrap to, and whether nobody
    /// was without a key before this, as far as could be told.
    async fn grant_held(
        &self,
        room: &RoomView,
        w: &Writer,
        voice: &Voice,
        held: &[(KeyName, ciris_edge::rooms::keys::KeyHandle)],
    ) -> Result<(Vec<String>, bool), Refusal> {
        use ciris_persist::ask::key_grants as kg;
        let mut excluded = Vec::new();
        if held.is_empty() {
            return Ok((excluded, false));
        }
        let dir = self.engine.federation_directory();
        let own = identity_ref(&w.pen.kid);
        let iss = w.iss().to_owned();
        let asked: Vec<(String, u64)> = held.iter().map(|(n, _)| (n.minter.clone(), n.epoch)).collect();
        let answer = kg::grantable_all(dir.as_ref(), &room.group, &asked, kg::GrantSigner { voice: &iss, key: &own })
            .await
            .map_err(|e| said(503, "community.undecided", "The room has no member list yet.", format!("persist key_grants::grantable_all({}): {e}", room.group)))?;
        if !answer.signer_seated {
            tracing::debug!(room = %room.group, "rooms: this device's key has no seat here yet; it grants nothing");
            return Ok((excluded, false));
        }
        let done = answer.mints.iter().all(|m| {
            m.pending.is_empty() && m.waiting.is_empty() && m.failed.is_empty() && m.to.iter().all(|r| r.to.key == own && m.entitling.is_some())
        });
        let vhead = voice.head().map_err(store)?;
        for m in &answer.mints {
            let Some((name, handle)) = held.iter().find(|(n, _)| n.minter == m.minter && n.epoch == m.epoch) else { continue };
            if !m.waiting.is_empty() || !m.failed.is_empty() {
                tracing::debug!(room = %room.group, minter = %m.minter, epoch = m.epoch, waits_on = m.waiting.len(), failed = ?m.failed,
                    "rooms: who still needs this mint is not fully decided");
            }
            let forwarded = m.minter != iss && m.minter != own;
            // A holder's forward concludes only where it cites the grant that
            // entitles it (Persist 62.8.0).
            if forwarded && m.entitling.is_none() {
                continue;
            }
            // One mint that can't be handed on never stops the others.
            match self.grant_mint(room, w, &vhead, &answer.signer_roster_heads, name, handle, m, &own).await {
                Ok(none) => excluded.extend(none),
                Err(e) => tracing::debug!(refusal = %e, room = %room.group, epoch = m.epoch, "rooms: a mint's reach waits"),
            }
        }
        Ok((excluded, done))
    }

    /// The grant rows of one mint, to the recipients Persist named.
    #[allow(clippy::too_many_arguments)]
    async fn grant_mint(
        &self,
        room: &RoomView,
        w: &Writer,
        vhead: &Digest32,
        signer_roster: &[RowId],
        name: &KeyName,
        handle: &ciris_edge::rooms::keys::KeyHandle,
        m: &ciris_persist::ask::key_grants::MintToGrant,
        own: &str,
    ) -> Result<Vec<String>, Refusal> {
        let mut excluded = Vec::new();
        let mut sent = 0usize;
        let mut later = 0usize;
        // This device's own key too, for a mint of its own: that row shows who made
        // the mint, and so who has it, once one of the voice's devices is off (persist
        // 63.9.0, CC 4.4.3.22).
        for r in m.to.iter().filter(|r| r.to.key != own || m.entitling.is_none()) {
            // The heads held here do not seat the recipient and the minter,
            // not even together: no grant can conclude yet. Persist names it
            // again.
            let Some(head) = &r.head else {
                later += 1;
                continue;
            };
            let Some(kem) = r.kem_xwing_pubkey.as_ref().and_then(|k| <[u8; 1216]>::try_from(k.as_slice()).ok()) else {
                if r.to.key != own {
                    excluded.push(r.to.key.clone());
                }
                continue;
            };
            let g = {
                let keys = self.keys().await?;
                keys.k().grant_to_room_key(handle, &kem).await.map_err(keys_err)?
            };
            // CC rc23 3.3.2 (persist v62.3, #1323): addressed to the VOICE,
            // `recipient_key` the one key the wrap is to. It cites the heads
            // of the voice's key roster that seat it, the room's other heads,
            // and every removal no head has in its past (CC 4.4.3.22).
            let mut cited = r.to.roster_heads.clone();
            for x in &r.cite {
                if !cited.contains(x) {
                    cited.push(*x);
                }
            }
            let axis = GrantAxis::Epoch { community: &room.group, minter: &name.minter, epoch: name.epoch };
            // Two people let in at the same moment are seated at no one head: the
            // grant names them all then (persist 63.7.0, #1124).
            let further: Vec<Digest32> = r.further_heads.iter().map(|h| h.0).collect();
            let placement = GrantAt::PrivateRoom { kind: GroupKind::Community, id: &room.group, head: &head.0, further_heads: &further, voice: vhead };
            let to = pr::GrantTo { voice: &r.to.voice, key: &r.to.key, roster: &cited };
            let d = match &m.entitling {
                None => pr::key_grant_signed(&w.pen, signer_roster, &to, &axis, &placement, g.algorithm, &g.wrapped_dek, now_ms()),
                Some(e) => pr::forward_grant(&w.pen, signer_roster, &to, e, &axis, &placement, g.algorithm, &g.wrapped_dek, now_ms()),
            }
            .map_err(|e| write_failed("key_grant", e))?;
            self.sign_put(w, &d, "key_grant").await?;
            sent += 1;
        }
        if sent + later > 0 {
            tracing::info!(room = %room.group, epoch = name.epoch, minter = %name.minter, keys = sent, waiting_for_one_roster = later,
                forwarded = m.entitling.is_some(), "rooms: granted a mint to keys it had not reached");
        }
        Ok(excluded)
    }

    /// Every mint this node holds in the room, each to the keys it has not
    /// reached: the sweep that seats a later device's key in the room's
    /// earlier epochs and reaches a member whose seat concluded after the
    /// mint (CIRISServer#949). A mint of another voice is forwarded only to
    /// this voice's own later keys, so a person's new device reads what the
    /// other members wrote before it joined without waiting for them to be
    /// online.
    ///
    /// The whole look is taken where it can find somebody ([`reached`]). Answers
    /// whether it was left out because the last one still stands: then another is owed.
    async fn reach_room(&self, room: &RoomView, v: &Voice) -> Result<bool, Refusal> {
        let w = v.writer().await.map_err(store)?;
        let rid = RoomId(room.group.clone());
        let own = identity_ref(&w.pen.kid);
        let began = std::time::Instant::now();
        let wrap = self.wrap_set(&room.group).await?;
        // The voice's FIRST key mints as soon as the voice has a further key
        // (a person's later device), not at this device's first write: the
        // further key never mints under the voice's name (`ensure_mint`), so
        // it would wait for a key that does not exist until this device
        // happened to post (harness 12-12: the first device could not post
        // in a room its person's other device had joined and not yet
        // written in).
        if v.of_voice.is_none() {
            let has_key = {
                let g = self.keys().await?;
                g.k().ensure_loaded(&rid).await.map_err(keys_err)?;
                g.k().current_key(&rid, w.iss()).is_some()
            };
            if !has_key && wrap.iter().any(|t| t.voice == w.iss() && t.key != own) {
                if let Err(e) = self.ensure_mint(room, &w, v).await {
                    tracing::debug!(refusal = %e, room = %room.group, "rooms: the voice's first mint for its further key waits");
                }
            }
        }
        let mine: Vec<(KeyName, ciris_edge::rooms::keys::KeyHandle)> = {
            let g = self.keys().await?;
            g.k().ensure_loaded(&rid).await.map_err(keys_err)?;
            // Every key this node holds in the room: its own mints, and the
            // mints of other voices, which go only to this voice's own later
            // keys.
            g.k().keys_of(&rid).into_iter().collect()
        };
        let now = reached::State::new(own, mine.iter().map(|(n, _)| (n.minter.clone(), n.epoch)).collect(), wrap);
        if mine.is_empty() || now.gives_nobody(w.iss()) {
            return Ok(false);
        }
        if self.reached.stands(&room.group, &now, began) {
            return Ok(true);
        }
        self.carried.keys_looked_at();
        let (_, done) = self.grant_held(room, &w, v, &mine).await?;
        self.reached.looked(&room.group, now, done, began);
        Ok(false)
    }

    /// The wrap set: persist's `seats::wrap_set_to`, each key with its voice
    /// and the heads of the voice's key roster that seat it.
    async fn wrap_set(&self, group: &str) -> Result<Vec<seats::WrapTo>, Refusal> {
        let gid = seats::group_id32(group)
            .ok_or_else(|| Refusal::new(404, "community.not_found", group.to_owned()))?;
        let dir = self.engine.federation_directory();
        seats::wrap_set_to(dir.as_ref(), &gid).await.map_err(|e| {
            said(503, "community.undecided", "The room has no member list yet.", format!("persist seats::wrap_set_to({group}): {e}"))
        })
    }

    /// A room key's `kem_xwing_pubkey`, from its held `key:record`.
    async fn kem_of(&self, key: &str) -> Result<Option<Vec<u8>>, Refusal> {
        let dir = self.engine.federation_directory();
        let held = dir
            .edition2_statements_about("key:record", key)
            .await
            .map_err(store)?;
        Ok(held.iter().find_map(|st| {
            let r = rows::decode_statement(st).ok()?;
            bytes_of(&r.payload, "kem_xwing_pubkey")
        }))
    }

    /// Send a content row (text, reply, reaction, small inline file).
    pub async fn send(
        &self,
        room: &RoomView,
        person: &Writer,
        inner: &Value,
        answers: Option<RowId>,
    ) -> Result<Sent, Refusal> {
        let sent = self.send_dimension(room, person, CHAT_DIMENSION, inner, answers).await?;
        // Nobody is woken for a thumbs-up.
        if text_of(inner, "t").as_deref() != Some("reaction") {
            self.wake_the_others(&room.group, crate::wake::Kind::Message);
        }
        Ok(sent)
    }

    /// Send a content row of `dimension` (a `chat:*` row: a message, or a
    /// call row `chat:call:v1`), its inner map sealed in a private room.
    pub async fn send_dimension(
        &self,
        room: &RoomView,
        person: &Writer,
        dimension: &str,
        inner: &Value,
        answers: Option<RowId>,
    ) -> Result<Sent, Refusal> {
        let (w, voice) = self.writer_in(room, person).await?;
        let head = self.head(&room.group).await?;
        let at = now_ms();
        let (body, vhead, excluded) = self.body_for(room, &w, voice.as_ref(), dimension, inner).await?;
        let speaks = self.speaks_as(&w, vhead.as_ref()).await?;
        let facts = ContentFacts {
            kind: GroupKind::Community,
            group: &room.group,
            head: &head,
            prev: None,
            further_prev: &[],
            answers: answers.as_ref().map(|r| &r.0),
            voice: speaks.room_voice(),
            asserted_at_ms: at,
        };
        let d = pr::content_row(&w.pen, dimension, &body, &facts)
            .map_err(|e| write_failed("content_row", e))?;
        let id = self.sign_put_blind(&w, &d, "content_row").await?;
        // One line per row this node writes (CIRISServer#961): what a late
        // arrival on another node is measured from.
        tracing::info!(
            room = %room.group,
            row = %row_hex(&id),
            dimension,
            author = %w.iss(),
            asserted_at_ms = at,
            seated = room.roster.len(),
            excluded = excluded.len(),
            "rooms: content row written"
        );
        Ok(Sent { id, excluded })
    }

    /// The body of a content row: the inner map in clear (public), or
    /// `{epoch, minter, sealed}` (private) under the writer's own mint.
    async fn body_for(
        &self,
        room: &RoomView,
        w: &Writer,
        voice: Option<&Voice>,
        dimension: &str,
        inner: &Value,
    ) -> Result<(Value, Option<Digest32>, Vec<String>), Refusal> {
        let Some(voice) = voice else {
            return Ok((inner.clone(), None, Vec::new()));
        };
        let vhead = voice.head().map_err(store)?;
        let excluded = self.ensure_mint_to_write(room, w, voice).await?;
        let family = family_of_dimension(dimension)
            .ok_or_else(|| write_failed("family", dimension.to_owned()))?;
        let rid = RoomId(room.group.clone());
        let author = w.iss().to_owned();
        let minter = self.writes_as(&room.group, w).await;
        let kid = w.pen.kid;
        let pt = cde::encode(inner);
        let sealed = {
            let g = self.keys().await?;
            let k = g.k();
            let (name, handle) = k
                .current_key(&rid, &minter)
                .ok_or_else(|| keys_err(RoomsError::KeyNotHeld))?;
            let aad = chat_aad(&rid, &author, &name.minter, name.epoch, &family);
            match k.seal(&handle, &author, &kid, &pt, &aad) {
                Err(RoomsError::NoWrapTarget) => k.seal_alone(&handle, &author, &kid, &pt, &aad),
                other => other,
            }
            .map_err(keys_err)?
        };
        let body = map(vec![
            ("epoch", Value::Uint(sealed.epoch)),
            ("minter", t(&sealed.minter)),
            ("sealed", Value::Bytes(sealed.sealed)),
        ]);
        Ok((body, Some(vhead), excluded))
    }

    /// Edit an own content row: a `supersedes` with a new body.
    pub async fn edit(&self, room: &RoomView, person: &Writer, target: &RowId, inner: &Value) -> Result<RowId, Refusal> {
        let (w, voice) = self.writer_in(room, person).await?;
        let tst = first_statement(&self.engine, target)
            .await?
            .ok_or_else(|| Refusal::new(404, "chat.message_not_found", row_hex(target)))?;
        let tr = rows::decode_statement(&tst).map_err(|e| store(e))?;
        let dimension = text_of(&tr.payload, ciris_persist::federation::envelope::paths::DIMENSION).unwrap_or_else(|| CHAT_DIMENSION.into());
        let head = self.head(&room.group).await?;
        let (body, vhead, _) = self.body_for(room, &w, voice.as_ref(), &dimension, inner).await?;
        let speaks = self.speaks_as(&w, vhead.as_ref()).await?;
        let facts = ContentFacts {
            kind: GroupKind::Community,
            group: &room.group,
            head: &head,
            prev: None,
            further_prev: &[],
            answers: None,
            voice: speaks.room_voice(),
            asserted_at_ms: now_ms(),
        };
        let d = pr::content_edit(&w.pen, &dimension, &tst, &body, &facts)
            .map_err(|e| Refusal::new(403, "chat.not_the_author", e.to_string()))?;
        self.sign_put_blind(&w, &d, "content_edit").await
    }

    /// Withdraw (`recant` false) or recant an own content row.
    pub async fn retract(&self, room: &RoomView, person: &Writer, target: &RowId, recant: bool) -> Result<RowId, Refusal> {
        let (w, voice) = self.writer_in(room, person).await?;
        let tst = first_statement(&self.engine, target)
            .await?
            .ok_or_else(|| Refusal::new(404, "chat.message_not_found", row_hex(target)))?;
        let head = self.head(&room.group).await?;
        let vhead = voice.as_ref().map(Voice::head).transpose().map_err(store)?;
        let speaks = self.speaks_as(&w, vhead.as_ref()).await?;
        let r = Retraction {
            target_statement: &tst,
            head: &head,
            voice: speaks.room_voice(),
            asserted_at_ms: now_ms(),
        };
        let d = if recant {
            pr::content_recant(&w.pen, &r)
        } else {
            pr::content_withdraw(&w.pen, &r)
        }
        .map_err(|e| Refusal::new(403, "chat.not_the_author", e.to_string()))?;
        let row = self.sign_put(&w, &d, if recant { "content_recant" } else { "content_withdraw" }).await?.0;
        // A withdrawn or recanted file row's bytes are cut (persist's
        // `ask::blobs::cut_if_withdrawn`; a non-file row is left alone). 62.0.3:
        // the cut is read at THIS holder's copy (`node`), and the signer's own
        // copy is kept (CC 2.4.1.1).
        if let Some(node) = self.holder_key().await {
            match self.engine.cut_withdrawn_file_blob(target, &node).await {
                Ok(true) => tracing::info!(row = %row_hex(target), "rooms: a retracted file's bytes are cut"),
                Ok(false) => {}
                Err(e) => tracing::warn!(row = %row_hex(target), error = %e, "rooms: cut_if_withdrawn failed"),
            }
        }
        Ok(row)
    }

    /// **A row's payload as this node may read it** (CC 2.6.1.10). The
    /// store holds a statement bare: its blind members (a private body's
    /// `sealed`, a public body's text, a file's name) are disclosures. persist
    /// 62.0.4 `Engine::row_payload_opened` gives the payload with every
    /// disclosure this node holds put back, at every scope. Nothing held:
    /// `payload` is left as stored.
    /// A part that is not here is looked for (`texts_owed`).
    async fn disclosed(&self, id: &RowId, at_ms: u64, payload: &mut Value) {
        if !ciris_persist::federation::erasable::is_erasable(payload) {
            return;
        }
        match self.engine.row_payload_opened(id).await {
            Ok(Some(opened)) => {
                *payload = opened;
                if ciris_persist::federation::erasable::is_erasable(payload) {
                    self.text_is_owed(id, at_ms);
                }
            }
            Ok(None) => {
                self.text_is_owed(id, at_ms);
                tracing::debug!(row = %row_hex(id), "rooms: no opened payload here");
            }
            Err(e) => tracing::warn!(row = %row_hex(id), error = %e, "rooms: opening a row's disclosures failed"),
        }
    }

    /// This holder's key, as persist reads a copy's holder (62.0.3
    /// `cut_if_withdrawn`): the store's own derived key id. `None` when the
    /// store has no signer (nothing is cut then).
    async fn holder_key(&self) -> Option<String> {
        match self.engine.local_derived_key_id().await {
            Ok(k) => Some(k),
            Err(e) => {
                tracing::warn!(error = %e, "rooms: this holder's key id is unread; no withdrawn bytes are cut");
                None
            }
        }
    }

    /// Install into the room-key store every `key_grant:epoch:v1` this
    /// node's store holds for `person`'s voice in `room` (the grants are rows
    /// in persist; edge's call wire reads only the room-key store, so a held
    /// grant opens nothing until it is installed). A call installs at join
    /// and again while a publisher's key is not held (rev 13, F2).
    ///
    /// # Errors
    /// The store's refusal.
    pub async fn install_held_grants(&self, room: &RoomView, person: &str) -> Result<(), Refusal> {
        if !room.private {
            return Ok(());
        }
        let Some(v) = self
            .voices()
            .await?
            .get(&room.group)
            .await
            .map_err(store)?
            .filter(|v| v.person == person)
        else {
            return Ok(());
        };
        self.install_grants(room, &v).await
    }

    /// Install every held grant addressed to `person`'s voice in the room.
    /// Each grant costs a decapsulation, also one that is installed already,
    /// and every read of the room's messages asks: while no statement changed
    /// since all of them went in, there is none to install.
    async fn install_grants(&self, room: &RoomView, voice: &Voice) -> Result<(), Refusal> {
        let dir = self.engine.federation_directory();
        let of = format!("{} {}", room.group, voice.record_row);
        let install = async {
            match self.install_held(room, voice).await {
                Ok(true) => Ok(()),
                Ok(false) => Err(None),
                Err(refusal) => Err(Some(refusal)),
            }
        };
        match self.installed.get(dir.as_ref(), &of, install).await {
            Err(Some(refusal)) => Err(refusal),
            // One did not go in (said in the log): tried again at the next read.
            Ok(()) | Err(None) => Ok(()),
        }
    }

    /// Whether every grant held for `voice` in the room went in.
    async fn install_held(&self, room: &RoomView, voice: &Voice) -> Result<bool, Refusal> {
        let mut all = true;
        let w = voice.writer().await.map_err(store)?;
        let fam = family_of_dimension(KEY_GRANT_DIMENSION)
            .ok_or_else(|| store("no key_grant family"))?;
        let dir = self.engine.federation_directory();
        // A grant is about the VOICE (`sub`); it concludes only where the
        // roster reads its `recipient_key` as a live key of that voice, and
        // only a grant to THIS key opens with this key's secret.
        let own = identity_ref(&w.pen.kid);
        // A grant that went in before is neither judged nor decapsulated again
        // while its key is still held (edge lets the oldest go past 256 a room).
        // To judge one reads the whole room: until 2027-01-02 every grant there
        // ever was to this voice was judged after each new row (#1121).
        let held = self.keys_held(room).await;
        let went_in = self.grants_in.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
        let mut ids = Vec::new();
        for id in rows::rows_about_in_family(dir.as_ref(), &fam, w.iss()).await.map_err(store)? {
            // Of this room: a key is held by the name it has in its room.
            if went_in.get(&id).is_some_and(|n| n.room.0 != room.group || held.contains(&(n.minter.clone(), n.epoch))) {
                continue;
            }
            let Some(st) = first_statement(&self.engine, &id).await? else {
                continue;
            };
            let Ok(r) = rows::decode_statement(&st) else {
                continue;
            };
            // Of another room, or wrapped to another key of this voice.
            if text_of(&r.payload, "community").as_deref() != Some(room.group.as_str()) || text_of(&r.payload, "recipient_key").as_deref() != Some(own.as_str()) {
                continue;
            }
            use ciris_persist::ask::key_grants as kg;
            self.carried.grant_judged();
            match kg::grant_reading(dir.as_ref(), &id).await {
                Ok(kg::GrantReading::Concludes { key, by, .. }) if key == own => {
                    ids.push((u8::from(!matches!(by, kg::ConcludedBy::Sealer)), id, r));
                }
                Err(e) if kg::is_storage_failure(&e) => return Err(store(format!("persist key_grants::grant_reading: {e}"))),
                // One that waits is judged again once a row has come.
                _ => {}
            }
        }
        // As persist lists them: the minter's own first.
        ids.sort_by_key(|(rank, id, _)| (*rank, *id));
        let sk = voice.xwing().map_err(store)?;
        for (_, id, r) in ids {
            let p = &r.payload;
            let (Some(minter), Some(epoch), Some(wrapped)) = (
                text_of(p, "minter"),
                p.get_text("epoch").and_then(Value::as_u64),
                bytes_of(p, "wrapped_dek"),
            ) else {
                continue;
            };
            let name = KeyName {
                room: RoomId(room.group.clone()),
                minter,
                epoch,
            };
            let out = {
                let g = self.keys().await?;
                g.k().install_room_grant(&name, &wrapped, &sk, now_ms())
                    .await
                    .map_err(keys_err)
            };
            match out {
                Ok(_) => {
                    self.grants_in.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(id, name);
                }
                Err(e) => {
                    all = false;
                    tracing::debug!(error = %e, "rooms: a grant did not install");
                }
            }
        }
        Ok(all)
    }

    /// The message this device just wrote in `room`, as [`Self::messages`]
    /// shows it, without reading the room: a send is answered with it, and
    /// read every message of the room again to find it (until 0.7.7; a send
    /// slowed down with each message there was). `None`: it is not held or
    /// does not open here; the caller reads the room then.
    ///
    /// # Errors
    /// The store's.
    pub async fn just_sent(&self, room: &RoomView, id: &RowId) -> Result<Option<Message>, Refusal> {
        let Some(st) = first_statement(&self.engine, id).await? else { return Ok(None) };
        let Ok(mut row) = rows::decode_statement(&st) else { return Ok(None) };
        if row.row_type != "scores" {
            return Ok(None);
        }
        self.disclosed(id, row.asserted_at_ms, &mut row.payload).await;
        let h = Held { row };
        let (inner, unopened) = self.open(room, &h).await?;
        if unopened.is_some() {
            return Ok(None);
        }
        Ok(Some(Message {
            id: h.row.row_id,
            original: h.row.row_id,
            edits: None,
            author: h.row.author.clone().unwrap_or_default(),
            mine: true,
            asserted_at_ms: h.row.asserted_at_ms,
            answers: ref_of(&h.row.payload, "answers"),
            dimension: text_of(&h.row.payload, ciris_persist::federation::envelope::paths::DIMENSION).unwrap_or_default(),
            status: "live",
            status_row: None,
            inner,
            unopened,
            clear: if room.private { None } else { h.row.payload.get_text("body").cloned() },
        }))
    }

    /// The room's content as the client reads it, oldest first.
    pub async fn messages(&self, room: &RoomView, person: &str) -> Result<Vec<Message>, Refusal> {
        let my_voice = if room.private {
            let v = self
                .voices()
                .await?
                .get(&room.group)
                .await
                .map_err(store)?
                .filter(|v| v.person == person);
            if let Some(v) = &v {
                self.install_grants(room, v).await?;
            }
            v
        } else {
            None
        };
        let me = match &my_voice {
            Some(v) => v.iss().await.map_err(store)?,
            None => person.to_owned(),
        };
        // The oldest first. What was read and opened of the room before is not
        // read and opened again (`opened`).
        let all = self.rows_of_room(&room.group).await?;
        let keys = self.keys_held(room).await;
        // Composers (supersedes / withdraws / recants) by their target, from
        // the target's own author only.
        let by_id: BTreeMap<RowId, &opened::Kept> = all.iter().map(|h| (h.row.row_id, &**h)).collect();
        let mut edited_by: BTreeMap<RowId, &opened::Kept> = BTreeMap::new();
        let mut retracted: BTreeMap<RowId, (&'static str, RowId)> = BTreeMap::new();
        for h in &all {
            let Some(target) = ref_of(&h.row.payload, "target") else {
                continue;
            };
            let Some(tgt) = by_id.get(&target) else {
                continue;
            };
            if tgt.row.author != h.row.author {
                continue;
            }
            match h.row.row_type.as_str() {
                "supersedes" => {
                    edited_by.insert(target, h);
                }
                "withdraws" => {
                    retracted.insert(target, ("withdrawn", h.row.row_id));
                }
                "recants" => {
                    retracted.insert(target, ("recanted", h.row.row_id));
                }
                _ => {}
            }
        }
        let mut out: Vec<((u64, RowId), Message)> = Vec::new();
        for h in all.iter().filter(|h| h.row.row_type == "scores") {
            // A display-name row is not a message (0.6.7).
            if text_of(&h.row.payload, ciris_persist::federation::envelope::paths::DIMENSION).as_deref() == Some(NAME_DIMENSION) {
                continue;
            }
            // Walk the author's edit chain to its head.
            let mut cur: &opened::Kept = h;
            let mut prev: Option<RowId> = None;
            let mut seen = BTreeSet::new();
            while let Some(next) = edited_by.get(&cur.row.row_id) {
                if !seen.insert(next.row.row_id) {
                    break;
                }
                prev = Some(cur.row.row_id);
                cur = next;
            }
            let (status, status_row) = std::iter::once(h.row.row_id)
                .chain(seen.iter().copied())
                .find_map(|id| retracted.get(&id).copied())
                .map_or(("live", None), |(s, r)| (s, Some(r)));
            let opened = self.open_once(room, cur, &keys).await?;
            out.push(((h.row.asserted_at_ms, h.row.row_id), Message {
                id: cur.row.row_id,
                original: h.row.row_id,
                edits: prev,
                author: cur.row.author.clone().unwrap_or_default(),
                mine: cur.row.author.as_deref() == Some(me.as_str()),
                asserted_at_ms: cur.row.asserted_at_ms,
                answers: ref_of(&h.row.payload, "answers"),
                dimension: text_of(&cur.row.payload, ciris_persist::federation::envelope::paths::DIMENSION).unwrap_or_default(),
                status,
                status_row,
                inner: opened.0,
                unopened: opened.1,
                clear: if room.private { None } else { cur.row.payload.get_text("body").cloned() },
            }));
        }
        // A withdrawn small file is dropped whole (persist 62.0.3: its bytes
        // ride in the row), so its `withdraws` row is all that remains. That
        // row is written under the target's own family, and it stands in the
        // timeline as the withdrawn entry, at the withdrawal's instant.
        let fam_dim: BTreeMap<String, &'static str> = [CHAT_DIMENSION, FILE_DIMENSION]
            .into_iter()
            .filter_map(|d| family_of_dimension(d).map(|f| (f.to_string(), d)))
            .collect();
        let dir = self.engine.federation_directory();
        for h in all.iter().filter(|h| h.row.row_type == "withdraws") {
            let Some(target) = ref_of(&h.row.payload, "target") else {
                continue;
            };
            if by_id.contains_key(&target) || out.iter().any(|(_, m)| m.original == target) {
                continue;
            }
            if !erased_by_withdrawal(dir.as_ref(), &target).await? {
                continue;
            }
            let author = h.row.author.clone().unwrap_or_default();
            out.push(((h.row.asserted_at_ms, target), Message {
                id: target,
                original: target,
                edits: None,
                mine: author == me,
                author,
                asserted_at_ms: h.row.asserted_at_ms,
                answers: None,
                dimension: fam_dim.get(&h.row.family).copied().unwrap_or_default().to_owned(),
                status: "withdrawn",
                status_row: Some(h.row.row_id),
                inner: None,
                unopened: None,
                clear: None,
            }));
        }
        // A message sits where its first row's signed instant puts it (an
        // edit does not move it); the sort is stable on (instant, row id).
        out.sort_by_key(|(k, _)| *k);
        Ok(out.into_iter().map(|(_, m)| m).collect())
    }

    /// The held rows of `dimension`'s family placed in the room `group`.
    async fn held_in(&self, group: &str, dimension: &str) -> Result<Vec<Held>, Refusal> {
        self.held_where(group, dimension, |_| true).await
    }

    /// [`Self::held_in`], kept to the rows `pick` takes by what they say about
    /// themselves. Only the rows it answers are read: until 0.7.7 every row of
    /// the family was, so reading one room read the messages of all of them.
    async fn held_where(
        &self,
        group: &str,
        dimension: &str,
        pick: impl Fn(&content::Facts) -> bool,
    ) -> Result<Vec<Held>, Refusal> {
        let Some(fam) = family_of_dimension(dimension) else {
            return Ok(Vec::new());
        };
        let of_rooms = self.content_of(&fam).await?;
        let ids: Vec<RowId> = of_rooms.get(group).into_iter().flatten().filter(|(_, f)| pick(f)).map(|(id, _)| *id).collect();
        let mut out = Vec::new();
        for id in ids {
            let Some(st) = first_statement(&self.engine, &id).await? else {
                continue;
            };
            let Ok(mut row) = rows::decode_statement(&st) else {
                continue;
            };
            self.disclosed(&id, row.asserted_at_ms, &mut row.payload).await;
            out.push(Held { row });
        }
        Ok(out)
    }

    /// Open a row's body: in clear in a public room; under the named
    /// `(minter, epoch)` key in a private one.
    async fn open(&self, room: &RoomView, h: &Held) -> Result<(Option<Value>, Option<&'static str>), Refusal> {
        let Some(body) = h.row.payload.get_text("body") else {
            return Ok((None, if h.row.row_type == "scores" || h.row.row_type == "supersedes" {
                Some("no_body")
            } else {
                None
            }));
        };
        if !room.private {
            return Ok((Some(body.clone()), None));
        }
        let (Some(minter), Some(epoch), Some(sealed)) = (
            text_of(body, "minter"),
            body.get_text("epoch").and_then(Value::as_u64),
            bytes_of(body, "sealed"),
        ) else {
            // 0.7.8: the row is here and what opens it is on its way
            // (`texts_owed`); until now that read "malformed".
            let on_its_way = ciris_persist::federation::erasable::is_erasable(&h.row.payload);
            return Ok((None, Some(if on_its_way { "not_fetched" } else { "malformed_body" })));
        };
        let author = h.row.author.clone().unwrap_or_default();
        let aad = chat_aad(&RoomId(room.group.clone()), &author, &minter, epoch, &h.row.family);
        let kid = h.row.kid;
        let rid = RoomId(room.group.clone());
        let name_minter = minter.clone();
        let opened = {
            let g = self.keys().await?;
            let name = KeyName {
                room: rid,
                minter,
                epoch,
            };
            g.k().open_loaded(&name, &author, &kid, &sealed, &aad)
                .await
                .map_err(keys_err)
        };
        Ok(match opened {
            Ok(OpenOutcome::Plain { bytes, .. }) => match cde::decode(&bytes) {
                Ok(v) => (Some(v), None),
                Err(_) => (None, Some("malformed_body")),
            },
            Ok(OpenOutcome::Wait) => {
                tracing::info!(room = %room.group, row = %row_hex(&h.row.row_id), author = %author, minter = %name_minter, epoch, reason = "key_not_held", "rooms: content row not opened");
                (None, Some("key_not_held"))
            }
            Err(e) => {
                tracing::info!(room = %room.group, row = %row_hex(&h.row.row_id), author = %author, minter = %name_minter, epoch, reason = "open_failed", refusal = %e, "rooms: content row not opened");
                (None, Some("open_failed"))
            }
        })
    }

    // ─── Membership ─────────────────────────────────────────────────────────

    /// The person's device occurrence on this node (CC 3.3.6.1): an
    /// `identity:occurrence` with `identity_key_id` = the person,
    /// `occurrence_key_id` = this device's key ([`Voices::device`]),
    /// [`OccurrenceKind::DeviceUnderPerson`], authored and signed by the
    /// person, with the device's own voice over it (`further_voice`), and
    /// carrying the device's `room_binding_xwing_pubkey` (the X-Wing key an
    /// invitation into a private room is sealed to). The device's own
    /// `key:record` goes first. NOT the node's `publish_bind` self-route row:
    /// a node on a person's desktop or phone has both rows. Idempotent: a
    /// live device of the person already carrying this key is left alone.
    /// Answers the device's identity reference.
    pub async fn ensure_device_occurrence(&self, person: &Writer) -> Result<String, Refusal> {
        let voices = self.voices().await?;
        let dw = self.device_of(person).await?;
        let bkey = voices.binding(person.iss()).await.map_err(store)?;
        let bpub = bkey.public_key().as_bytes().to_vec();
        let dir = self.engine.federation_directory();
        // Every mail pass asks this. The answer is a function of the held
        // statements and of the keys named here, so it is read again only
        // when one of those changed.
        let own = crate::rooms::own_keys();
        let whom = person.iss().to_owned();
        let of = format!("{whom} {} {} {own:?}", dw.pen.iss, kem_mark(&bpub));
        let read = async {
            seats::devices_of(dir.as_ref(), &whom, false, ciris_persist::ask::seats::Reader::of_keys(own.as_ref())).await.map(|ds| {
                ds.into_iter().any(|d| {
                    d.key == dw.pen.iss && d.room_binding_xwing_pubkey.as_deref() == Some(bpub.as_slice())
                })
            })
        };
        let held = self.device_placed.get(dir.as_ref(), &of, read).await.unwrap_or(false);
        if held {
            return Ok(dw.pen.iss.clone());
        }
        // A device that is to be taken off, or was, states nothing by itself.
        if let Some(why) = self.quiet_now(person.iss(), None).await {
            tracing::info!(why = %why, "rooms: the person's device occurrence is not stated now");
            return Ok(dw.pen.iss.clone());
        }
        let row = self.put_device_occurrence(person, &dw, &bpub, None, false).await?;
        let live = seats::devices_of(dir.as_ref(), &person.iss().to_owned(), false, ciris_persist::ask::seats::Reader::of_keys(crate::rooms::own_keys().as_ref())).await;
        if !live.as_ref().is_ok_and(|d| d.iter().any(|d| d.key == dw.pen.iss)) {
            let lacks = ciris_persist::ask::admit::lacks(dir.as_ref(), &row).await;
            let concluded = seats::row_concluded(dir.as_ref(), &row).await;
            self.note(format!(
                "device occurrence {} not live on its own node: devices_of {:?}; row_concluded {:?}; lacks {:?}",
                row_hex(&row),
                live.as_ref().map(|d| d.iter().map(|d| d.key.clone()).collect::<Vec<_>>()),
                concluded,
                lacks.map(|l| l.iter().map(row_hex).collect::<Vec<_>>())
            ));
        }
        tracing::info!(
            person = %person.iss(),
            device = %dw.pen.iss,
            row = %row_hex(&row),
            live = ?live.as_ref().map(|d| d.iter().any(|d| d.key == dw.pen.iss)),
            "rooms: the person's device occurrence carries its room_binding_xwing_pubkey"
        );
        self.note(format!("device occurrence {} for {} (device {})", row_hex(&row), person.iss(), dw.pen.iss));
        Ok(dw.pen.iss.clone())
    }

    /// **A contact is added: this person's device rows are addressed to them**
    /// (CIRISServer#921; CC part 5 "an occurrence follows its bindings"). The
    /// person's owner binding of this node and their device occurrence, each
    /// at `self` with `for_key_id` = the contact, so the contact's node can
    /// fetch them (edge `fetch_person`) and seal an invitation to the binding
    /// key with no by-hand introduction. Once per (person, contact).
    ///
    /// # Errors
    /// A producer's or the door's refusal.
    pub async fn address_to_contact(
        &self,
        person: &Writer,
        contact: &str,
        contact_code: Option<&str>,
    ) -> Result<bool, Refusal> {
        if contact == person.iss() {
            return Ok(false);
        }
        let voices = self.voices().await?;
        if voices.addressed_to(person.iss(), contact).await.map_err(store)? {
            return Ok(false);
        }
        self.ensure_device_occurrence(person).await?;
        // The addressed owner binding of this node (CC rc23 2.6.1.4 / 2.6.8,
        // persist v62.3): P's binding of this node addressed to the contact,
        // with the code the contact was added from. Its audience is P's self
        // and the contact, so every node of P reads it back as one of P's
        // contacts (`ask::person::contacts_of`), a device added later too.
        let node_engine = crate::node_key::node_engine(&self.engine)
            .map_err(|e| write_failed("addressed owner_binding (node engine)", e))?;
        let node = node_engine
            .composite_signer("addressed owner binding")
            .map_err(|e| write_failed("addressed owner_binding (node signer)", e))?;
        let nkey = ciris_persist::federation::edition2::produce::composite_public_key(node)
            .await
            .map_err(|e| write_failed("addressed owner_binding (node key)", e))?;
        let nkid = thumbprint(&nkey);
        let node_pen = Pen {
            kid: nkid,
            iss: identity_ref(&nkid),
        };
        let scopes: Vec<String> = crate::auth::ownership::OWNER_BINDING_INFRA_SCOPES
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let d = pr::owner_binding_for(
            &person.pen,
            &node_pen.iss,
            &scopes,
            &ciris_persist::ask::produce::BindingScope::SelfScope,
            Some(&ciris_persist::ask::produce::Addressed { contact, contact_code }),
            now_ms(),
        )
        .map_err(|e| write_failed("addressed owner_binding", e))?;
        let (_, owner_st) = self.sign_put(person, &d, "owner_binding (addressed to a contact)").await?;
        let nd = pr::further_voice(&owner_st, &node_pen)
            .map_err(|e| write_failed("addressed owner_binding node voice", e))?;
        let sig = node
            .sign_composite(&nd.sig_structure)
            .await
            .map_err(|e| write_failed("addressed owner_binding node voice", e))?;
        self.put(&nd.assemble(sig), "owner_binding node voice (addressed)").await?;
        // The addressed device occurrence.
        let dw = self.device_of(person).await?;
        let bpub = voices.binding(person.iss()).await.map_err(store)?.public_key().as_bytes().to_vec();
        // The addressed binding just written is held in one voice for a
        // moment, and this node's own owner reading waits while it is: the
        // door then reads this node as no recipient of its own addressed
        // occurrence (CC 6.1.9, "neither the signer's nor the contact's").
        // Asked again for a few seconds; the catch-up pass writes it later
        // if it still waits (persist `owed_by` AddressedOccurrence).
        let mut tries = 0;
        let row = loop {
            match self.put_device_occurrence(person, &dw, &bpub, Some(contact), false).await {
                Ok(row) => break row,
                Err(r) if tries < 6 && r.to_string().contains("neither the signer's nor") => {
                    tries += 1;
                    tokio::time::sleep(std::time::Duration::from_millis(700)).await;
                }
                Err(r) => return Err(r),
            }
        };
        voices.mark_addressed_to(person.iss(), contact).await.map_err(store)?;
        self.note(format!("device occurrence {} of {} addressed to contact {contact}", row_hex(&row), person.iss()));
        self.wake().await;
        Ok(true)
    }

    /// Sign and put the person's device occurrence (the device key's record
    /// first, when not held): at the person's `self`, and when `for_key_id`
    /// names a contact, addressed to that contact too (CC 6.1.9; persist's
    /// `may_receive` then serves it to that person's nodes). `refs.head` is
    /// the person's current roster head, a held row.
    async fn put_device_occurrence(
        &self,
        person: &Writer,
        dw: &Writer,
        bpub: &[u8],
        for_key_id: Option<&str>,
        at_federation: bool,
    ) -> Result<RowId, Refusal> {
        use ciris_persist::ask::produce::{Occurrence, OccurrenceKind};
        if dw.pen.iss == person.pen.iss {
            return self.put_own_pair_row(person, bpub, for_key_id, at_federation).await;
        }
        let dir = self.engine.federation_directory();
        let now = now_ms();
        // The device key's own record (identity_type user).
        let dkey = ciris_persist::federation::edition2::produce::composite_public_key(dw.signer())
            .await
            .map_err(|e| store(format!("device key: {e}")))?;
        let rec_held = dir
            .edition2_statements_about("key:record", &dw.pen.iss)
            .await
            .map_err(store)?
            .into_iter()
            .next();
        let (rec_row, _) = match rec_held {
            Some(st) => (RowId::of_statement(&st).ok_or_else(|| store("device key record"))?, st),
            None => {
                // The device key's record is issued by the PERSON (`iss` =
                // the person, `sub` = the device key), signed by the device
                // key: the kernel's device-add cases (persons.* `rec.k2`),
                // drafted by persist's `KeyRecord { issuer: Some(person) }`.
                let d = pr::key_record(&KeyRecord {
                    key: &dkey,
                    identity_types: &["user"],
                    asserted_at_ms: now,
                    valid_until_ms: None,
                    evidence: None,
                    room: None,
                    issuer: Some(person.iss()),
                })
                .map_err(|e| write_failed("key_record (device key)", e))?;
                self.sign_put(&dw, &d, "key_record (device key, issued by the person)").await?
            }
        };
        // `refs.head`: the person's current self-roster head (persist's
        // `current_roster_heads`); with none read, the person's own
        // `key:record` row (the first bind of an identity names it).
        //
        // An ADDRESSED occurrence names the person's `key:record` instead:
        // the contact's node must HOLD the head or the row waits there, and
        // the person's newest occurrence row is placed at `self` (never
        // served to the contact), while the key record travels with the
        // person's rows (persist 62.0.5, #921).
        let heads = if for_key_id.is_some() || at_federation {
            // (At `federation` too: a stranger holds the person's key record,
            // never their self-placed roster head.)
            None
        } else {
            ciris_persist::federation::edition2::occurrence::current_roster_heads(dir.as_ref(), person.iss())
                .await
                .ok()
                .flatten()
        };
        let (head, further) = match heads {
            Some((h, f)) => (h.0, f.into_iter().map(|r| r.0).collect::<Vec<_>>()),
            None => {
                let st = self
                    .person_record(person.iss())
                    .await?
                    .ok_or_else(|| Refusal::new(409, "rooms.person_record_not_held", person.iss().to_owned()))?;
                (RowId::of_statement(&st).ok_or_else(|| store("person key record"))?.0, Vec::new())
            }
        };
        let _ = rec_row;
        let d = pr::occurrence(
            &person.pen,
            &Occurrence {
                kind: OccurrenceKind::DeviceUnderPerson { bound_key_types: &["user"] },
                identity_key_id: person.iss(),
                occurrence_key_id: &dw.pen.iss,
                device_class: DEVICE_CLASS,
                asserted_at_ms: now,
                valid_until_ms: None,
                hardware_attestation: None,
                encryption_pubkeys: None,
                transport: None,
                dial_hints: &[],
                head: &head,
                further_heads: &further,
                // The kernel's device-add cases cite nothing; the device
                // key's record is held beside the row.
                cites: &[],
                room_binding_xwing_pubkey: Some(bpub),
                // At the person's self; addressed, it also reaches the one
                // contact it names (CC 6.1.9).
                at: if at_federation {
                    ciris_persist::ask::produce::BindingScope::Federation
                } else {
                    ciris_persist::ask::produce::BindingScope::SelfScope
                },
                for_key_id,
            },
        )
        .map_err(|e| write_failed("identity:occurrence (device under person)", e))?;
        let (row, pst) = self.sign_put(person, &d, "identity:occurrence (person's voice)").await?;
        let dv = pr::further_voice(&pst, &dw.pen).map_err(|e| write_failed("identity:occurrence device voice", e))?;
        self.sign_put(&dw, &dv, "identity:occurrence (device's voice)").await?;
        Ok(row)
    }

    /// The person's voice over the owner binding of ANOTHER node of theirs,
    /// addressed to `contact` (CC 2.6.8, 5.4.6): asked by a device joined by
    /// the add-device code when it adds a contact. The contact's node serves
    /// the person's rows only to nodes it reads as the person's, and without
    /// this binding it never read the joined node as one (field 12-11: the
    /// joined device's invitation answered 409 invitee_has_no_binding_key,
    /// its fetch NotReachableWithoutCode). That node adds its own voice.
    ///
    /// # Errors
    /// The signing door's.
    pub async fn addressed_binding_for(&self, person: &Writer, node: &str, contact: &str, contact_code: Option<&str>) -> Result<Vec<u8>, Refusal> {
        let scopes: Vec<String> = crate::auth::ownership::OWNER_BINDING_INFRA_SCOPES
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let d = pr::owner_binding_for(
            &person.pen,
            node,
            &scopes,
            &ciris_persist::ask::produce::BindingScope::SelfScope,
            Some(&ciris_persist::ask::produce::Addressed { contact, contact_code }),
            now_ms(),
        )
        .map_err(|e| write_failed("addressed owner_binding (another node)", e))?;
        let (_, st) = self.sign_put(person, &d, "owner_binding (another node, addressed to a contact)").await?;
        Ok(st)
    }

    /// This node's own voice over its owner binding addressed to a contact,
    /// which the person's other node signed ([`Self::addressed_binding_for`]).
    ///
    /// # Errors
    /// The node signer; the door's.
    pub async fn add_own_binding_voice(&self, owner_st: &[u8]) -> Result<(), Refusal> {
        let node_engine = crate::node_key::node_engine(&self.engine)
            .map_err(|e| write_failed("addressed owner_binding (node engine)", e))?;
        let node = node_engine
            .composite_signer("addressed owner binding")
            .map_err(|e| write_failed("addressed owner_binding (node signer)", e))?;
        let nkey = ciris_persist::federation::edition2::produce::composite_public_key(node)
            .await
            .map_err(|e| write_failed("addressed owner_binding (node key)", e))?;
        let nkid = thumbprint(&nkey);
        let node_pen = Pen { kid: nkid, iss: identity_ref(&nkid) };
        self.put(owner_st, "owner_binding (addressed, from the person's node)").await?;
        let nd = pr::further_voice(owner_st, &node_pen)
            .map_err(|e| write_failed("addressed owner_binding node voice", e))?;
        let sig = node
            .sign_composite(&nd.sig_structure)
            .await
            .map_err(|e| write_failed("addressed owner_binding node voice", e))?;
        self.put(&nd.assemble(sig), "owner_binding node voice (addressed)").await?;
        self.wake().await;
        Ok(())
    }

    /// **The person ends a contact** (CIRISServer#956; CC 2.6.7: "Withdrawing
    /// the binding ends the contact on every node of the signer's self").
    /// With the person's pen: persist's `claim_withdraw` of each live owner
    /// binding, of any node of the person, addressed to `contact`. The
    /// withdrawal carries the binding's `for_key_id` (CC 2.4.1.1: it reaches
    /// the row's audience, the named party among them), so the person's own
    /// nodes and the contact's node read the binding as ended, and nobody
    /// else is sent anything. (`revoke_owner_binding` is for ending the
    /// ownership of a node: a key revocation is placed where the node key's
    /// record is, a commons row every node receives.) Then each occurrence
    /// of the person's devices addressed to `contact`, which no binding
    /// calls for any more, is withdrawn as persist's occurrence planner owes
    /// it (CC part 5, "An occurrence follows its bindings"). The mark that
    /// the rows were addressed is cleared, so adding the contact again
    /// writes them again. Every node of the person then reads the contact as
    /// ended (persist `contact_ends`): its direct-link standing goes, and
    /// each device drops the contact. Answers how many rows were written.
    ///
    /// # Errors
    /// The contacts read; a binding whose person's statement is not held;
    /// the producer's or the door's refusal.
    pub async fn end_contact(&self, person: &Writer, contact: &str) -> Result<usize, Refusal> {
        let dir = self.engine.federation_directory();
        let who = person.iss().to_owned();
        let live = ciris_persist::ask::person::contacts_of(dir.as_ref(), &who).await.map_err(store)?;
        let now = now_ms();
        let mut written = 0;
        for b in live.iter().filter(|b| b.contact == contact) {
            // The statement the withdrawal names: the one in the person's
            // name (the node's own voice is the binding's second statement).
            let statements = dir.edition2_voices(&b.binding).await.map_err(store)?;
            let Some(target) = statements
                .iter()
                .find(|st| rows::decode_statement(st).is_ok_and(|r| r.iss == who))
            else {
                return Err(store(format!(
                    "the person's statement of the binding {} addressed to {contact} is not held",
                    row_hex(&b.binding)
                )));
            };
            let d = addressed_binding_withdrawal(dir.as_ref(), &person.pen, &b.node, target, None, now)
                .await
                .map_err(|e| write_failed("withdrawal of an owner binding addressed to a contact", e))?;
            self.sign_put(person, &d, "withdraws (an owner binding addressed to a contact)").await?;
            written += 1;
            tracing::info!(contact, node = %b.node, binding = %row_hex(&b.binding),
                "rooms: the person withdrew an owner binding addressed to a contact");
        }
        written += self.withdraw_addressed_occurrences(person, contact).await;
        self.voices().await?.clear_addressed_to(&who, contact).await.map_err(store)?;
        self.wake().await;
        Ok(written)
    }

    /// The occurrences of the person's devices addressed to `contact` that
    /// persist's planner (`occurrence_plan::plan_occurrences`) owes a
    /// withdrawal now, signed with `person` and kept. Answers how many.
    async fn withdraw_addressed_occurrences(&self, person: &Writer, contact: &str) -> usize {
        use ciris_persist::ask::occurrence_plan::{plan_occurrences, OwedScope, PlannedDraft};
        let dir = self.engine.federation_directory();
        let plan = match plan_occurrences(dir.as_ref(), &person.iss().to_owned(), &[]).await {
            Ok(p) => p,
            Err(e) => {
                tracing::info!(contact, error = %e, "rooms: the occurrences addressed to an ended contact are not read yet; they are withdrawn later");
                return 0;
            }
        };
        let Ok(Some(rec)) = self.person_record(person.iss()).await else { return 0 };
        let Some(rec_row) = RowId::of_statement(&rec) else { return 0 };
        let now = now_ms();
        let mut done = 0;
        for w in plan.withdrawals.iter().filter(|w| matches!(&w.scope, OwedScope::Addressed(c) if c == contact)) {
            // The head the planner names is in force; with none, the
            // person's key record, as the addressed occurrence named it.
            let head = w.heads.first().copied().unwrap_or(rec_row.0);
            let cites = [rec_row.0];
            let template = pr::Eviction {
                placement: pr::GrantPlacement::SelfScope,
                identity_key_id: person.iss(),
                occurrence_key_id: &w.device,
                author: None,
                for_key_id: None,
                revoked_at_ms: now,
                effective_at_ms: now,
                head: &head,
                further_heads: &[],
                cites: &cites,
                trusted_through: &[],
                asserted_at_ms: now,
            };
            let d = match w.draft(&person.pen, &template) {
                Ok(PlannedDraft::Addressed { draft, .. } | PlannedDraft::Row(draft)) => draft,
                Err(e) => {
                    tracing::warn!(contact, device = %w.device, error = %e, "rooms: an occurrence addressed to an ended contact could not be drafted");
                    continue;
                }
            };
            match self.sign_put(person, &d, "identity:occurrence_revocation (addressed to an ended contact)").await {
                Ok(_) => done += 1,
                Err(r) => tracing::warn!(contact, device = %w.device, refusal = %r, "rooms: an occurrence addressed to an ended contact was not withdrawn"),
            }
        }
        done
    }

    /// **The contacts the person ended, and when** (CIRISServer#956; persist
    /// 63.3.1 `Engine::contact_ends`): every end of a binding of one of the
    /// person's nodes addressed to a contact, a withdrawal or (as a test
    /// build of 0.7.7 wrote them) an owner's revocation, with the instant it
    /// states. A device compares `latest()` with its own acceptance of the
    /// contact ([`Self::contact_accepted_at`]): an end after the acceptance
    /// ends the contact here and nothing new is signed for it; an acceptance
    /// at or after the end is a fresh contact.
    ///
    /// `waiting` and `failed` are not "no end": an end may rest on a row not
    /// held yet. A caller acts on the ends it has and looks again; it adopts
    /// nothing while the reading is incomplete ([`ContactEndsRead::complete`]).
    ///
    /// # Errors
    /// The read's.
    pub async fn contact_ends(&self, person: &str) -> Result<ContactEndsRead, Refusal> {
        let r = crate::shared_read::contact_ends_of(&self.engine, person).await.map_err(store)?;
        if !r.waiting.is_empty() || !r.failed.is_empty() {
            tracing::debug!(person, waiting = r.waiting.len(), failed = ?r.failed,
                "rooms: the ends of the person's contacts are read in part; looked at again on the next pass");
        }
        let mut complete = r.waiting.is_empty() && r.failed.is_empty();
        // CIRISServer#1092 (round 5): Start over ends the bindings of ONE node,
        // its contact bindings among them, and is not the person removing a
        // contact. Once the person claims the node again its old ends are
        // listed (they are ends on a node the person owns), and without this
        // every other device of theirs would drop every contact. A reset
        // signs all its rows at one instant (`owner_binding_ends`), so an end
        // on node N that states the instant at which the person ended a binding
        // of N itself is the reset's and is left out.
        let dir = self.engine.federation_directory();
        let ownership = ciris_verify_core::namespace_match::family_id(crate::auth::ownership::OWNERSHIP_FAMILY);
        let mut reset_at: BTreeMap<String, BTreeSet<u64>> = BTreeMap::new();
        for node in r.ends.iter().map(|e| e.node.clone()).collect::<BTreeSet<_>>() {
            let mut at = BTreeSet::new();
            for family in ["key:revocation", ownership.as_str()] {
                for st in dir.edition2_statements_about(family, &node).await.unwrap_or_default() {
                    if let Ok(row) = rows::decode_statement(&st) {
                        at.extend(crate::owner_binding_ends::instant_of_node_end(&row, person));
                    }
                }
            }
            reset_at.insert(node, at);
        }
        let live = match crate::shared_read::contacts_of(dir.as_ref(), person).await {
            Ok(l) => l.iter().map(|c| (c.contact.clone(), c.node.clone())).collect::<Vec<_>>(),
            Err(e) => {
                tracing::debug!(person, error = %e, "rooms: the person's live contacts are not read; ends that may be a reset's wait");
                complete = false;
                Vec::new()
            }
        };
        let (latest, folded_complete) = crate::owner_binding_ends::contact_ends_latest(
            r.ends.iter().map(|e| (e.contact.as_str(), e.node.as_str(), e.at_ms)),
            &reset_at,
            &live,
            now_ms(),
        );
        complete &= folded_complete;
        Ok(ContactEndsRead { latest, complete })
    }

    /// A held row's `asserted_at`, POSIX ms (`None`: not held or not a row).
    pub async fn row_asserted_at(&self, row: &RowId) -> Option<u64> {
        let dir = self.engine.federation_directory();
        match rows::load_row(dir.as_ref(), row).await {
            Ok(ciris_persist::ask::rows::Loaded::Row(r)) => u64::try_from(r.asserted_at_ms).ok(),
            _ => None,
        }
    }

    /// **This device drops a contact the person ended** (CC 2.6.8): the
    /// contact's dial hints, the wish to link to its nodes, the acceptance
    /// record and the mark that the rows were addressed. No removal mark is
    /// set: the ended bindings are not live, so the contact is not adopted
    /// back, and if the person adds the contact again on any device it
    /// comes back here as a new contact. Answers the nodes dropped.
    pub async fn drop_ended_contact(&self, person: &str, contact: &str) -> Vec<String> {
        use ciris_persist::federation::edition2::contact::{list_dial_hints, remove_dial_hints};
        let dir = self.engine.federation_directory();
        let nodes: Vec<String> = match list_dial_hints(dir.as_ref()).await {
            Ok(h) => h.into_iter().filter(|h| h.identity.as_deref() == Some(contact)).map(|h| h.node).collect(),
            Err(e) => {
                tracing::info!(contact, error = %e, "rooms: an ended contact's dial hints are not read yet; it is dropped later");
                return Vec::new();
            }
        };
        let mut dropped = Vec::with_capacity(nodes.len());
        for n in nodes {
            match remove_dial_hints(dir.as_ref(), &n).await {
                Ok(_) => {
                    self.unwant_peer(&n).await;
                    dropped.push(n);
                }
                Err(e) => tracing::warn!(contact, node = %n, error = %e, "rooms: an ended contact's dial hints were not removed"),
            }
        }
        if let Ok(voices) = self.voices().await {
            let _ = voices.set_contact_accepted(person, contact, None).await;
            let _ = voices.clear_addressed_to(person, contact).await;
            // 0.7.8: it "comes back here as a new contact", with its own way.
            let _ = voices.drop_contact_source(person, contact).await;
        }
        let _ = crate::connect_requests::stop(self, person, contact, crate::connect_requests::reason::CONTACT_REMOVED).await;
        dropped
    }

    /// Every room key this node holds, to every key it has not reached
    /// (`reach_all`), run from the catch-up pass: a grant written before the
    /// recipient's seat concluded names heads that do not seat it and never
    /// concludes, and nothing ran the sweep again once the seat did (harness
    /// 12-12: the first device waited for its voice's room key from the
    /// later device and never got it). Persist's `unreached` lists only what
    /// no CONCLUDING grant reached, so a pass with nothing owed writes
    /// nothing.
    pub async fn catch_up_room_keys(&self) {
        self.own_further_keys_prove_possession().await;
        self.reach_all().await;
    }

    /// **A further room key of this device proves possession as itself**
    /// (CC 3.3.6.4; persist 62.8.0). From 0.6.8 to 0.6.9 a later device's
    /// room key cosigned its placement with `iss` = the voice, which no
    /// Verify has ever read as the key's own voice: the key was never
    /// proven a key of the voice, and persist 62.8.0 reads nothing an
    /// unproven key signed. So for each room where this device's key is a
    /// further key, it adds ONE statement to its existing placement row:
    /// the same payload, signed by the key as itself. Nothing else is
    /// rewritten; every node that receives it then reads what the key
    /// already signed. Done once per room (a flag), tried again each pass
    /// until the placement is held here.
    async fn own_further_keys_prove_possession(&self) {
        let Ok(voices) = self.voices().await else { return };
        let Ok(all) = voices.all().await else { return };
        let dir = self.engine.federation_directory();
        for v in all.iter().filter(|v| v.of_voice.is_some() && !v.group.is_empty()) {
            let flag = format!("possession/{}", v.group);
            if voices.flag(&flag).await.unwrap_or(true) {
                continue;
            }
            let Some(voice) = v.of_voice.clone() else { continue };
            let Ok(signer) = v.signer() else { continue };
            let Ok(own) = Writer::of(signer).await else { continue };
            let own_key = own.iss().to_owned();
            // The placement: an occurrence of this key under the voice.
            let mut ids: Vec<RowId> = rows::rows_about(dir.as_ref(), &own_key).await.unwrap_or_default();
            if let Some(record_row) = hex::decode(&v.record_statement).ok().and_then(|st| RowId::of_statement(&st)) {
                for role in ["cites", "also.cites"] {
                    if let Ok(more) = rows::rows_naming_role(dir.as_ref(), &record_row, role).await {
                        ids.extend(more);
                    }
                }
            }
            let mut done = false;
            let mut found = false;
            let mut placement_row: Option<RowId> = None;
            for id in ids {
                let Ok(sts) = dir.edition2_voices(&id).await else { continue };
                let decoded: Vec<_> = sts.iter().filter_map(|st| rows::decode_statement(st).ok().map(|r| (st, r))).collect();
                let Some((first, r0)) = decoded.first() else { continue };
                let is_placement = r0.family == ciris_persist::federation::edition2::occurrence::OCCURRENCE_FAMILY
                    && r0.payload.get_text("identity_key_id").and_then(Value::as_text) == Some(voice.as_str())
                    && r0.payload.get_text("occurrence_key_id").and_then(Value::as_text) == Some(own_key.as_str());
                if !is_placement {
                    continue;
                }
                found = true;
                placement_row = Some(id);
                if decoded.iter().any(|(_, r)| r.iss == own_key) {
                    done = true;
                    break;
                }
                let d = match pr::further_voice(first, &own.pen) {
                    Ok(d) => d,
                    Err(e) => {
                        tracing::warn!(room = %v.group, error = %e, "rooms: this device's room key could not draft its own voice over its placement");
                        continue;
                    }
                };
                match self.sign_put(&own, &d, "room key placement (the key's own voice)").await {
                    Ok(_) => {
                        tracing::info!(room = %v.group, key = %own_key, row = %row_hex(&id),
                            "rooms: this device's room key added its own voice to its placement (proof of possession)");
                        done = true;
                    }
                    Err(r) => tracing::warn!(room = %v.group, refusal = %r, "rooms: this device's room key could not add its own voice to its placement"),
                }
                break;
            }
            if done {
                let _ = voices.set_flag(&flag).await;
                self.wake().await;
                // What each statement of the placement, and of this node's
                // in-room binding signed by the key, now reads as (persist
                // 62.8.0 `voice_readings`): the upgrade's own evidence.
                let label = |r: &Result<Vec<([u8; 32], ciris_persist::ask::admit::VoiceReading)>, _>| match r {
                    Ok(v) => v.iter().map(|(_, x)| format!("{x:?}")).collect::<Vec<_>>().join(" | "),
                    Err(_) => String::from("unread"),
                };
                if let Some(id) = placement_row {
                    let why = self.engine.voice_readings(&id.0).await;
                    tracing::info!(room = %v.group, row = %row_hex(&id), statements = %label(&why),
                        "rooms: this device's room key placement, by statement");
                }
                if let Ok(Some(sts)) = voices.in_room(&v.group).await {
                    if let Some(id) = sts.first().and_then(|st| RowId::of_statement(st)) {
                        let why = self.engine.voice_readings(&id.0).await;
                        let concluded = seats::row_concluded(dir.as_ref(), &id).await;
                        tracing::info!(room = %v.group, row = %row_hex(&id), statements = %label(&why), concluded = ?concluded,
                            "rooms: this node's in-room binding by that key, by statement");
                    }
                }
            } else if !found {
                tracing::debug!(room = %v.group, "rooms: this device's room key placement is not held here yet; its own voice waits");
            }
        }
    }

    /// This device's own occurrence statements under `person`, for a
    /// binding claim: the challenger then seals its challenge to THIS
    /// device's binding key. Empty on a person's first device (its own key
    /// is the person's).
    async fn own_device_occurrence(&self, person: &str) -> Vec<Vec<u8>> {
        let Ok(Some(device)) = self.own_device_key(person).await else { return Vec::new() };
        let dir = self.engine.federation_directory();
        let Ok(ds) = seats::devices_of(dir.as_ref(), &person.to_owned(), false, ciris_persist::ask::seats::Reader::of_keys(crate::rooms::own_keys().as_ref())).await else { return Vec::new() };
        let Some(row) = ds.iter().find(|d| d.key == device).and_then(|d| d.occurrence_row) else { return Vec::new() };
        if device == person {
            // The newest row of the first key may be one for another contact, which
            // this reader's door refuses, and which is not theirs to see.
            return self.own_pair_row_for_all(person).await.into_iter().collect();
        }
        dir.edition2_voices(&row).await.unwrap_or_default().into_iter().take(2).collect()
    }

    /// Remember which device a claiming room key named in its claim.
    fn note_claimed_device(&self, room: &str, key: &str, occurrence: &[Vec<u8>]) {
        for st in occurrence {
            if let Ok(r) = rows::decode_statement(st) {
                if let Some(dev) = r.payload.get_text("occurrence_key_id").and_then(Value::as_text) {
                    claimed_devices()
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .insert((room.to_owned(), key.to_owned()), dev.to_owned());
                    return;
                }
            }
        }
    }

    /// Every voice key this node signs with in rooms (the `voices` persist's
    /// `owed_by` takes: the inviting voices).
    ///
    /// # Errors
    /// The sealed store.
    pub async fn own_voice_keys(&self) -> Result<Vec<String>, Refusal> {
        let mut out = Vec::new();
        for v in self.voices().await?.all().await.map_err(store)? {
            if let Ok(w) = v.writer().await {
                out.push(w.iss().to_owned());
            }
        }
        out.sort();
        out.dedup();
        Ok(out)
    }

    /// Seal the invitation of `proposal` again, to `invitee`'s live device
    /// `device` (persist `owed_by` InvitationSeal, CIRISServer#982): a device
    /// that went live after the invitation left. Answers whether one was
    /// sent now (`false`: not an invitation of this node, or already sealed
    /// to that key).
    ///
    /// # Errors
    /// The sealed store; the device read; the mail.
    pub async fn reseal_invitation(&self, proposal: &RowId, invitee: &str, device: &str) -> Result<bool, Refusal> {
        let voices = self.voices().await?;
        let Some((rcpt, pt)) = voices.invitation(&row_hex(proposal)).await.map_err(store)? else {
            return Ok(false);
        };
        if self.used_pair_invitation(&row_hex(proposal)).await {
            return Ok(false);
        }
        let dir = self.engine.federation_directory();
        let Some(kem) = seats::devices_of(dir.as_ref(), &invitee.to_owned(), false, ciris_persist::ask::seats::Reader::of_keys(crate::rooms::own_keys().as_ref()))
            .await
            .map_err(|e| store(format!("devices_of: {e}")))?
            .into_iter()
            .find(|d| d.key == device)
            .and_then(|d| d.room_binding_xwing_pubkey)
        else {
            return Ok(false);
        };
        let mark = format!("inv_sealed/{}/{}", row_hex(proposal), kem_mark(&kem));
        if voices.flag(&mark).await.map_err(store)? {
            return Ok(false);
        }
        let id = self.send_envelope(rcpt, &kem, &pt).await?;
        voices.set_flag(&mark).await.map_err(store)?;
        tracing::info!(proposal = %row_hex(proposal), invitee = %invitee, device = %device, envelope = %id,
            "rooms: an invitation was sealed again to a device of the invitee that came after it");
        Ok(true)
    }

    /// This node's own device occurrence, addressed to `contact` with both
    /// voices here (the person's pen and this node's device key): owed when
    /// the contact was added before this device's occurrence existed there.
    ///
    /// # Errors
    /// The sealed store; the signing door's.
    pub async fn address_own_occurrence(&self, person: &Writer, contact: &str) -> Result<(), Refusal> {
        let voices = self.voices().await?;
        let dw = self.device_of(person).await?;
        let bpub = voices.binding(person.iss()).await.map_err(store)?.public_key().as_bytes().to_vec();
        self.put_device_occurrence(person, &dw, &bpub, Some(contact), false).await?;
        self.wake().await;
        Ok(())
    }

    /// The person's voice over an occurrence of ANOTHER device of theirs,
    /// addressed to `contact` (CC 6.1.9), for that device to add its own
    /// voice (CC 3.3.6: the occurrence key's statement over the same payload
    /// is its proof of possession; the row waits for it). Asked by a device
    /// joined by the add-device code, which holds no key of the person, when
    /// it adds a contact: without it the contact can seal only to the
    /// person's other devices, and mail reaching the joined device does not
    /// open there (field 12-11, CIRISServer#985). Answers the person-signed
    /// statement; this node's door holds it until the device's voice comes.
    ///
    /// # Errors
    /// 409 `rooms.device_not_live` when `device` is no live device of the
    /// person with a room-binding key here; the signing door's.
    pub async fn addressed_occurrence_for(&self, person: &Writer, device: &str, contact: &str) -> Result<Vec<u8>, Refusal> {
        use ciris_persist::ask::produce::{Occurrence, OccurrenceKind};
        let dir = self.engine.federation_directory();
        let bpub = seats::devices_of(dir.as_ref(), &person.iss().to_owned(), false, ciris_persist::ask::seats::Reader::of_keys(crate::rooms::own_keys().as_ref()))
            .await
            .map_err(|e| store(format!("devices_of: {e}")))?
            .into_iter()
            .find(|d| d.key == device)
            .and_then(|d| d.room_binding_xwing_pubkey)
            .ok_or_else(|| Refusal::new(409, "rooms.device_not_live", format!("{device} is no live device of {} with a room-binding key here", person.iss())))?;
        let st = self
            .person_record(person.iss())
            .await?
            .ok_or_else(|| Refusal::new(409, "rooms.person_record_not_held", person.iss().to_owned()))?;
        let head = RowId::of_statement(&st).ok_or_else(|| store("person key record"))?.0;
        let d = pr::occurrence(
            &person.pen,
            &Occurrence {
                kind: OccurrenceKind::DeviceUnderPerson { bound_key_types: &["user"] },
                identity_key_id: person.iss(),
                occurrence_key_id: device,
                device_class: DEVICE_CLASS,
                asserted_at_ms: now_ms(),
                valid_until_ms: None,
                hardware_attestation: None,
                encryption_pubkeys: None,
                transport: None,
                dial_hints: &[],
                head: &head,
                further_heads: &[],
                cites: &[],
                room_binding_xwing_pubkey: Some(&bpub),
                at: ciris_persist::ask::produce::BindingScope::SelfScope,
                for_key_id: Some(contact),
            },
        )
        .map_err(|e| write_failed("identity:occurrence (another device, addressed)", e))?;
        let (_, pst) = self.sign_put(person, &d, "identity:occurrence (person's voice, for another device)").await?;
        Ok(pst)
    }

    /// This device's own voice over an occurrence the person's other node
    /// signed for it ([`Self::addressed_occurrence_for`]): the person's
    /// statement is put here, then this device's.
    ///
    /// # Errors
    /// The door's; the sealed store.
    pub async fn add_own_occurrence_voice(&self, person: &str, pst: &[u8]) -> Result<(), Refusal> {
        let dw = Writer::of(self.device_key(person).await?)
            .await
            .map_err(store)?;
        self.put(pst, "identity:occurrence (person's voice, from the person's node)").await?;
        let dv = pr::further_voice(pst, &dw.pen).map_err(|e| write_failed("identity:occurrence device voice", e))?;
        self.sign_put(&dw, &dv, "identity:occurrence (device's voice)").await?;
        self.wake().await;
        Ok(())
    }

    /// CC 5.4.6 ("an occurrence follows its bindings"): where a node's owner
    /// binding is placed at `federation` (the node is announced), the owner's
    /// nodes sign one occurrence row of each device there too. It carries the
    /// device's room-binding key, which is what lets a stranger seal a contact
    /// request or an invitation to the person; the canonical serves it with
    /// the person's rows. Written once per person on this node; nothing is
    /// written for an unannounced node (its occurrence rides sealed inside the
    /// request instead). Answers whether a row was written now.
    pub async fn ensure_federation_device_occurrence(&self, person: &Writer) -> Result<bool, Refusal> {
        let voices = self.voices().await?;
        if voices.flag(&format!("occ_fed/{}", person.iss())).await.map_err(store)? {
            return Ok(false);
        }
        let Some(node) = crate::node_key::wire_identity() else { return Ok(false) };
        match crate::auth::ownership::owner_binding_is_announced(&self.engine, node, person.iss()).await {
            Ok(true) => {}
            Ok(false) => return Ok(false),
            Err(e) => {
                tracing::debug!(error = %e, "rooms: announced state unread; the federation device occurrence waits");
                return Ok(false);
            }
        }
        let dw = self.device_of(person).await?;
        if self.quiet_now(person.iss(), None).await.is_some() {
            return Ok(false);
        }
        let bpub = voices.binding(person.iss()).await.map_err(store)?.public_key().as_bytes().to_vec();
        let row = self.put_device_occurrence(person, &dw, &bpub, None, true).await?;
        voices.set_flag(&format!("occ_fed/{}", person.iss())).await.map_err(store)?;
        tracing::info!(person = %person.iss(), row = %row_hex(&row),
            "rooms: the person's device occurrence is placed at federation (this node is announced): strangers can seal to them");
        self.answer_for(person.iss()).await?;
        self.wake().await;
        Ok(true)
    }

    /// This node's device binding key of the person (the X-Wing key their
    /// device occurrence carries): an answer to the person is sealed to it.
    async fn own_binding_pub(&self, person: &Writer) -> Result<Vec<u8>, Refusal> {
        self.ensure_device_occurrence(person).await?;
        let sk = self.voices().await?.binding(person.iss()).await.map_err(store)?;
        self.answer_for(person.iss()).await?;
        Ok(sk.public_key().as_bytes().to_vec())
    }

    /// The signed rows that introduce the person's device on this node to
    /// another node: the person's `key:record`, the device key's
    /// `key:record`, and every statement of the person's held
    /// `identity:occurrence` rows. Signed rows only: the receiving door
    /// verifies each.
    pub async fn device_rows(&self, person: &Writer) -> Result<Vec<Vec<u8>>, Refusal> {
        let device = self.ensure_device_occurrence(person).await?;
        let dir = self.engine.federation_directory();
        let mut out = Vec::new();
        if let Some(r) = self.person_record(person.iss()).await? {
            out.push(r);
        }
        out.extend(dir.edition2_statements_about("key:record", &device).await.map_err(store)?);
        let fam = ciris_verify_core::namespace_match::family_id(
            ciris_persist::federation::edition2::occurrence::OCCURRENCE_FAMILY,
        );
        for id in rows::rows_about_in_family(dir.as_ref(), &fam, &device).await.map_err(store)? {
            let voices = dir.edition2_voices(&id).await.map_err(store)?;
            // A row for one contact is for that contact: nobody else's door takes
            // it, and it would tell them who the person's contacts are.
            let for_one = voices.first().and_then(|st| rows::decode_statement(st).ok()).is_some_and(|r| r.payload.get_text("for_key_id").is_some());
            if !for_one {
                out.extend(voices);
            }
        }
        Ok(out)
    }

    /// **The rows a contact needs from this person, and no other contact's:**
    /// the person's key record, this node's key record, the device key's
    /// record, and every statement of the owner binding and of the device
    /// occurrence ADDRESSED to `contact` (CC 5.4.6: they ride sealed inside
    /// the contact request and inside the acceptance).
    async fn contact_rows_for(&self, person: &Writer, contact: &str) -> Result<Vec<Vec<u8>>, Refusal> {
        let dir = self.engine.federation_directory();
        let device = self.ensure_device_occurrence(person).await?;
        let mut out = Vec::new();
        if let Some(r) = self.person_record(person.iss()).await? {
            out.push(r);
        }
        let node = crate::node_key::wire_identity().map(str::to_owned).unwrap_or_default();
        for key in [node.as_str(), device.as_str()] {
            if let Some(st) = dir.edition2_statements_about("key:record", key).await.map_err(store)?.into_iter().next() {
                out.push(st);
            }
        }
        let addressed_to_contact = |st: &[u8]| {
            rows::decode_statement(st).ok().and_then(|r| text_of(&r.payload, "for_key_id")).as_deref() == Some(contact)
        };
        let own_fam = ciris_verify_core::namespace_match::family_id(crate::auth::ownership::OWNERSHIP_FAMILY);
        let occ_fam = ciris_verify_core::namespace_match::family_id(
            ciris_persist::federation::edition2::occurrence::OCCURRENCE_FAMILY,
        );
        for (fam, about) in [(&own_fam, node.as_str()), (&occ_fam, device.as_str())] {
            for id in rows::rows_about_in_family(dir.as_ref(), fam, &about.to_owned()).await.map_err(store)? {
                let voices = dir.edition2_voices(&id).await.map_err(store)?;
                if voices.first().is_some_and(|st| addressed_to_contact(st)) {
                    out.extend(voices);
                }
            }
        }
        // This node's route: the contact's node dials it from this.
        for st in self.node_route_rows().await? {
            if !out.contains(&st) {
                out.push(st);
            }
        }
        Ok(out)
    }

    /// **The sealed contact request, and the sealed acceptance** (CC 5.4.6,
    /// "first contact through a forwarder"): this person's rows for `contact`
    /// ([`Self::contact_rows_for`]) sealed to each binding key of the
    /// contact's devices held here, addressed to the contact's person key,
    /// and handed to the mailbox. A node with a link that answers for the
    /// contact gets them directly; otherwise a forwarder (the canonical
    /// group) carries them, and holds them while the contact is away. Each
    /// call uses fresh envelope ids (a forwarder does not forward one id
    /// twice). Answers the envelopes' recipients (device keys sealed to); 0
    /// when no binding key of the contact is held yet.
    ///
    /// # Errors
    /// The store, the seal, or the mailbox.
    pub async fn send_contact_rows_sealed(&self, person: &Writer, contact: &str) -> Result<usize, Refusal> {
        let rcpt = identity_ref_thumbprint(contact).ok_or_else(|| {
            said(400, "contacts.malformed_body", "That didn't work, and it isn't anything you did. Update CIRIS, then try again.", "the contact is not an identity reference")
        })?;
        let dir = self.engine.federation_directory();
        let mut kems: Vec<Vec<u8>> = match seats::devices_of(dir.as_ref(), &contact.to_owned(), false, ciris_persist::ask::seats::Reader::of_keys(crate::rooms::own_keys().as_ref())).await {
            Ok(devs) => devs.into_iter().filter_map(|d| d.room_binding_xwing_pubkey).collect(),
            Err(e) => {
                tracing::debug!(error = %e, "contacts: devices_of(contact) undecided");
                Vec::new()
            }
        };
        kems.sort();
        kems.dedup();
        if kems.is_empty() {
            return Ok(0);
        }
        let rows = self.contact_rows_for(person, contact).await?;
        for kem in &kems {
            self.send_rows("", rcpt, kem, &rows).await?;
        }
        self.note(format!("contact rows for {contact}: {} row statement(s) sealed to {} device key(s)", rows.len(), kems.len()));
        Ok(kems.len())
    }

    /// Invite `invitee` (a person's identity reference) into `room`: a sealed
    /// envelope to the invitee's identity thumbprint, sealed to the
    /// `room_binding_xwing_pubkey` of EACH live device occurrence of the
    /// invitee that carries one (CC 3.3.6.1: the member is on each DEVICE's
    /// `identity:occurrence` row), read from the occurrence rows held
    /// (`seats::devices_of`).
    ///
    /// `introduction`: signed rows that introduce the invitee's devices (the
    /// invitee's [`Self::device_rows`]: key records and occurrence
    /// statements), put through this node's door before the read. Only
    /// signed rows; nothing in it is trusted unverified.
    pub async fn invite(
        &self,
        room: &RoomView,
        person: &Writer,
        invitee: &str,
        introduction: &[Vec<u8>],
    ) -> Result<String, Refusal> {
        self.invite_with(room, person, invitee, introduction, false).await
    }

    /// The room to write into for the chat of `owner` with `other`
    /// ([`pair::Pair::write_room`]), when there is one.
    pub async fn pair_room(&self, owner: &str, other: &str) -> Result<Option<RoomView>, Refusal> {
        Ok(self.pair(owner, other).await?.write_room().cloned())
    }

    /// The other person of a two-person room this node holds, when `group`
    /// is one.
    pub async fn pair_with(&self, group: &str) -> Option<String> {
        self.voices().await.ok()?.pair_with(group).await.ok().flatten()
    }

    /// Whether `person` is in `room` as this node can tell (CIRISServer#1072,
    /// `community.already_member`): a public room's roster names persons; in
    /// a private one, the person's own room key held here, or a roster key
    /// whose binding this node opened names them. A member whose binding is
    /// not opened here is not known, and is not refused by this.
    pub async fn person_in_room(&self, room: &RoomView, person: &str) -> bool {
        if !room.private {
            return room.roster.iter().any(|k| k == person);
        }
        if let Ok(Some(k)) = self.speaker(room, person).await {
            if room.roster.contains(&k) {
                return true;
            }
        }
        room.roster.iter().any(|k| self.person_behind(&room.group, k).as_deref() == Some(person))
    }

    /// Whether `other` is one of `owner`'s contacts (CIRISServer#1072,
    /// `community.not_a_contact`): CC 2.6.8, the person's owner binding
    /// addressed to them (persist `ask::person::contacts_of`), or a contact
    /// recorded on this node by its code (`list_dial_hints`), and not removed
    /// here. `None`: neither could be read (nothing is refused on it).
    pub async fn is_contact(&self, owner: &str, other: &str) -> Option<bool> {
        if self.contact_removed(owner, other).await.unwrap_or(false) {
            return Some(false);
        }
        let dir = self.engine.federation_directory();
        let mut read = false;
        match crate::shared_read::contacts_of(dir.as_ref(), owner).await {
            Ok(cs) if cs.iter().any(|c| c.contact == other) => return Some(true),
            Ok(_) => read = true,
            Err(e) => tracing::debug!(error = %e, "rooms: the person's contacts are not readable"),
        }
        match ciris_persist::federation::edition2::contact::list_dial_hints(dir.as_ref()).await {
            Ok(hints) if hints.iter().any(|h| h.identity.as_deref() == Some(other)) => return Some(true),
            Ok(_) => read = true,
            Err(e) => tracing::debug!(error = %e, "rooms: the contacts' dial hints are not readable"),
        }
        read.then_some(false)
    }

    /// Remember the two-person room `owner` opened with `other`.
    /// The person's name as another device of theirs holds it: kept here as
    /// the name the person gave, when this device holds no name of its own
    /// for them (a device added later; a name stated here always wins).
    pub async fn adopt_person_name(&self, person: &str, name: &str) {
        self.names_ready().await;
        let Ok(Some(name)) = clean_name(name) else { return };
        if self.names().own.get(person).is_some_and(|n| !n.is_empty()) {
            return;
        }
        if self.names().given.get(person).is_some_and(|(_, n)| *n == name) {
            return;
        }
        let at = now_ms();
        if let Ok(voices) = self.voices().await {
            if let Err(e) = voices.name_put(&format!("name/given/{person}"), &format!("{at}\n{name}")).await {
                tracing::debug!(error = %e, "names: the person's name from their other device was not kept");
            }
        }
        self.names().given.insert(person.to_owned(), (at, name));
        crate::shared_read::changed();
        self.names_dirty.store(true, std::sync::atomic::Ordering::Relaxed);
        tracing::info!(person = %person, "names: this device took its person's name from their other device");
    }

    /// Who the pair room `group` is with, by this device's record.
    pub async fn pair_of_room(&self, group: &str) -> Option<String> {
        self.voices().await.ok()?.pair_with(group).await.ok().flatten()
    }

    /// [`Self::fetch_invitee_rows`] for a caller with no request of its own
    /// (the add by ID alone): what each node asked answered, in words.
    pub async fn fetch_person_rows(&self, person: &str) -> Option<String> {
        self.fetch_invitee_rows(person, "contact lookup", false).await.map(|a| a.said)
    }

    /// **A person looked up by their ID alone.** The nodes their announce
    /// package names, once this node holds it.
    ///
    /// An announced person's package (their key record, each node's key
    /// record, the owner bindings and device occurrences at `federation`) is
    /// public and is served on request by any node that holds it: the
    /// canonical group by default, and every other linked node. So an add by
    /// ID asks the linked nodes, waits for the rows they offer to land, and
    /// reads the person's nodes from this store. Returns the nodes (never
    /// `own_node`) and what each asked node answered. Empty after `wait`: the
    /// person has not announced, does not exist, or no linked node holds them
    /// yet (the asker cannot tell which).
    pub async fn lookup_person_nodes(&self, person: &str, own_node: &str, wait: std::time::Duration) -> (Vec<String>, String) {
        let dir = self.engine.federation_directory();
        let deadline = std::time::Instant::now() + wait;
        let mut said = String::new();
        let mut linked: Vec<String> = Vec::new();
        let mut round = 0u32;
        loop {
            // A read that cannot answer yet (a row of the package still on
            // its way) is carried in the answer, never dropped: "nobody by
            // that ID" and "their rows are half here" are different findings.
            let (nodes, waiting): (Vec<String>, Option<String>) =
                match crate::auth::ownership::nodes_owned_by(dir.as_ref(), person).await {
                    Ok(v) => (v.into_iter().filter(|n| n != own_node).collect(), None),
                    Err(e) => (Vec::new(), Some(format!("{e:#}"))),
                };
            if !nodes.is_empty() || std::time::Instant::now() >= deadline {
                if let Some(w) = waiting {
                    said = format!("{said}; own store: {w}");
                }
                if !linked.is_empty() {
                    said = format!("{said}; linking to: {}", linked.join(" "));
                }
                return (nodes, said);
            }
            // The package is held but cannot be read yet: a node's route row
            // names the rows before it, and the first of those was written
            // before the node was announced, so no third party serves it. The
            // node itself hands them over when a link to it opens. So the
            // nodes the person's bindings NAME are named to edge (dialled,
            // through a relay if need be); the reading then answers.
            if waiting.is_some() && round % 4 == 0 {
                if let (Some(mesh), Ok(cands)) = (
                    self.mesh(),
                    crate::auth::ownership::owner_binding_candidates(dir.as_ref(), person).await,
                ) {
                    for n in cands.iter().filter(|n| n.as_str() != own_node) {
                        let r = match mesh.want_peer(n).await {
                            Ok(true) => "wanted",
                            Ok(false) => "no_usable_route",
                            Err(_) => "refused",
                        };
                        let line = format!("{n}={r}");
                        if !linked.contains(&line) {
                            linked.push(line);
                        }
                    }
                }
            }
            // Ask at once, then again every few seconds: a seat that has not
            // admitted the package yet answers empty the first time. (Edge
            // answers a repeat inside a minute without asking; the first
            // answer is the one kept.)
            if round % 4 == 0 {
                // Bounded by the lookup's own deadline: the fetch dials and
                // asks each linked node in turn (up to 20 s + 15 s per node),
                // and a device with several links answered long after its
                // caller gave up (client dial 12-12: a short-code add on a
                // joined device never answered within 30 s; CIRISServer#991).
                let left = deadline.saturating_duration_since(std::time::Instant::now());
                match tokio::time::timeout(left, self.fetch_person_rows(person)).await {
                    Ok(Some(s)) if said.is_empty() => said = s,
                    Ok(_) => {}
                    Err(_) => said = format!("{said}; the linked nodes did not answer within the lookup's wait"),
                }
                crate::mesh_runtime::wake_store().await;
            }
            round += 1;
            tokio::time::sleep(std::time::Duration::from_millis(750)).await;
        }
    }

    /// The nodes this one is linked to (the canonical first among them) and
    /// the contact's node for `person` (this node's dial hints), each asked
    /// for the rows it holds about them. `None` when there is nobody to ask,
    /// or no mesh runs here. `label` names the asker in the line that says,
    /// ten seconds later, what became of the offered rows. A node asked less
    /// than a minute ago is left out ([`Self::turns_to_ask`]; `sparing`: also
    /// one whose answer held no rows).
    async fn fetch_invitee_rows(&self, person: &str, label: &str, sparing: bool) -> Option<connect::AskedAbout> {
        let mesh = self.mesh()?;
        let dir = self.engine.federation_directory();
        let hints = ciris_persist::federation::edition2::contact::list_dial_hints(dir.as_ref()).await.ok()?;
        // Where the person's rows are: the node a contact names for them,
        // else the nodes this store already reads as theirs, else every node
        // this one is linked to (a peer that never saw them answers empty).
        let mut nodes: Vec<String> = hints
            .iter()
            .filter(|h| h.identity.as_deref() == Some(person))
            .map(|h| h.node.clone())
            .collect();
        if nodes.is_empty() {
            nodes = crate::auth::ownership::nodes_owned_by(dir.as_ref(), person).await.unwrap_or_default();
        }
        nodes.sort();
        nodes.dedup();
        let theirs: BTreeSet<String> = nodes.iter().cloned().collect();
        // The person's announce package (their key record, their node's key
        // record, owner binding and occurrence at `federation`) is held by
        // the canonical and by any other announced node, available on
        // request: ask every node this one is already linked to FIRST (no
        // dial, an answer in one round trip), then the person's own nodes.
        // Two NAT'd nodes may never link directly (CIRISServer#944).
        let mut linked: Vec<String> = mesh.attributed_peers().into_iter().filter(|p| !nodes.contains(p)).collect();
        linked.sort();
        linked.dedup();
        linked.extend(nodes);
        let (nodes, left_out) = self.turns_to_ask(person, linked, sparing);
        for n in &nodes {
            self.note_node_asked(person, n, theirs.contains(n));
        }
        let before = if nodes.is_empty() { 0 } else { self.statements_about(person).await };
        let counts = self.mesh_counts();
        // EVERY NODE IS ASKED AT ONCE, never one after another. Edge's fetch
        // can wait a whole minute on one node: a responder that already has a
        // lookup pending for this node's key refuses the second
        // (`mesh_request_person_rows_key_pending`), and edge asks again after
        // its 60 s window. Asked in turn, a node that holds none of the rows
        // (another member of a room of three) made the caller wait that
        // minute before the person's own node was asked at all, and an
        // invitation into a room of three answered nothing for over 60 s
        // (CIRISServer#1030). The wait is now the slowest single node's.
        let ask = |node: String| {
            let mesh = &mesh;
            let is_theirs = theirs.contains(&node);
            async move {
                let began = std::time::Instant::now();
                // A contact's code may be the only link to its node (no mesh
                // in common): with no route in force, dial the code first,
                // then ask until the new link answers.
                let dialled = self.dial_contact(&node, std::time::Duration::from_secs(20)).await;
                let until = std::time::Instant::now() + std::time::Duration::from_secs(if dialled.is_some() { 15 } else { 0 });
                let mut offer = connect::Offer::Nothing;
                let mut told = false;
                let line = loop {
                    // First, or a person who is not announced is not given: it
                    // must know that this node is a contact's. A node that can't
                    // be reached yet is told with the next look.
                    if is_theirs && !told {
                        told = self.say_whose_node_this_is(mesh, person, &node).await.is_ok();
                    }
                    match mesh.fetch_person_answer(&node, person).await {
                        Ok(a) => {
                            self.note_node_answer(person, &node, is_theirs, Ok(&a));
                            offer = connect::Offer::of(&a);
                            break format!("{node}: {a:?}");
                        }
                        Err(_) if std::time::Instant::now() < until => {
                            // The route lands within a second or two of the
                            // link, and a person waits for this answer.
                            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                        }
                        Err(e) => {
                            self.note_node_answer(person, &node, is_theirs, Err(&e));
                            let dial = match &dialled {
                                Some(Err(d)) => format!(" (dial by code: {d})"),
                                Some(Ok(())) => " (dialled by code)".to_owned(),
                                None => String::new(),
                            };
                            break format!("{node}: {e}{dial}");
                        }
                    }
                };
                let took = began.elapsed();
                if took >= SLOW_FETCH {
                    tracing::info!(
                        node = %node, person = %person, took_ms = u64::try_from(took.as_millis()).unwrap_or(u64::MAX),
                        answer = %line.chars().take(160).collect::<String>(),
                        "rooms: a node was slow to answer for a person's rows"
                    );
                }
                (line, offer)
            }
        };
        let answers = futures_util::future::join_all(nodes.into_iter().map(ask)).await;
        self.asked_about(person, label, answers, &left_out, before, counts)
    }

    /// [`Self::invite`]; `pair` marks the invitation as a two-person chat
    /// (the invitee's inbox shows it on the inviter's contact row).
    pub async fn invite_with(
        &self,
        room: &RoomView,
        person: &Writer,
        invitee: &str,
        introduction: &[Vec<u8>],
        pair: bool,
    ) -> Result<String, Refusal> {
        self.public_rooms_gate(room.private, "invite into a public room")?;
        let (w, voice) = self.writer_in(room, person).await?;
        let rcpt = identity_ref_thumbprint(invitee).ok_or_else(|| {
            said(400, "membership.invitee_malformed", "That person's identity couldn't be read.", "the invitee is not an identity reference")
        })?;
        for st in introduction {
            self.admit_carried(st, "the invitee's introduction row").await;
        }
        let dir = self.engine.federation_directory();
        let kems_of = |read: &Result<Vec<seats::Device>, _>| -> Vec<Vec<u8>> {
            match read {
                Ok(devs) => devs.iter().filter_map(|d: &seats::Device| d.room_binding_xwing_pubkey.clone()).collect(),
                Err(e) => {
                    tracing::debug!(error = %e, "rooms: devices_of(invitee) undecided");
                    Vec::new()
                }
            }
        };
        let mut read = seats::devices_of(dir.as_ref(), &invitee.to_owned(), false, ciris_persist::ask::seats::Reader::of_keys(crate::rooms::own_keys().as_ref())).await;
        let mut kems: Vec<Vec<u8>> = kems_of(&read);
        // CIRISServer#921: none held here, so ask the contact's node for the
        // person's rows (edge `fetch_person`) and wait for them to land
        // through the door, instead of a by-hand introduction.
        let mut asked = "no fetch: an introduction was given or a key is held".to_owned();
        if kems.is_empty() && introduction.is_empty() {
            // The nodes are asked in the background and the invitation goes
            // on the moment the invitee's binding key reads here, whichever
            // node gave it. It used to wait for EVERY node's answer first, and
            // one node can take a minute to give none (see
            // `fetch_invitee_rows`); the person asking waited that out, and
            // past a client's own timeout (CIRISServer#1030). The fetch is
            // left to finish by itself: edge keeps a mark per fetch in flight
            // that only its end clears.
            let began = std::time::Instant::now();
            let (host, who) = (self.clone(), invitee.to_owned());
            let mut fetch = Some(tokio::spawn(async move {
                host.fetch_invitee_rows(&who, "an invitation to a room", false).await.map(|a| a.said)
            }));
            let mut fetched: Option<Option<String>> = None;
            let mut landed_by = began + INVITE_FETCH_WAIT;
            loop {
                if fetch.as_ref().is_some_and(tokio::task::JoinHandle::is_finished) {
                    let got = match fetch.take() {
                        Some(h) => h.await.ok().flatten(),
                        None => None,
                    };
                    if got.is_none() {
                        // Nobody to ask: nothing will land, so nothing is waited for.
                        fetched = Some(None);
                        break;
                    }
                    // Every node has answered: the rows have INVITEE_ROWS_WAIT
                    // to come through the door, within the whole wait.
                    landed_by = landed_by.min(std::time::Instant::now() + INVITEE_ROWS_WAIT);
                    fetched = Some(got);
                }
                read = seats::devices_of(dir.as_ref(), &invitee.to_owned(), false, ciris_persist::ask::seats::Reader::of_keys(crate::rooms::own_keys().as_ref())).await;
                kems = kems_of(&read);
                if !kems.is_empty() || std::time::Instant::now() >= landed_by {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            }
            asked = match &fetched {
                Some(Some(f)) => f.clone(),
                Some(None) => "no node to ask (no contact, owned node or linked peer), or no mesh runs".into(),
                None => format!("the nodes asked had not all answered after {} s", began.elapsed().as_secs()),
            };
            if let Some(Some(f)) = &fetched {
                self.note(format!("invite: fetched the rows of {invitee}: {f}"));
            }
            let took = began.elapsed();
            if took >= SLOW_FETCH {
                tracing::info!(
                    invitee = %invitee, took_ms = u64::try_from(took.as_millis()).unwrap_or(u64::MAX),
                    key_read = !kems.is_empty(), nodes_answered = fetched.is_some(),
                    "rooms: an invitation waited for the invitee's rows"
                );
            }
        }
        kems.sort();
        kems.dedup();
        if kems.is_empty() {
            let seen = match &read {
                Ok(devs) => format!(
                    "devices_of answered {} live device(s): {:?}",
                    devs.len(),
                    devs.iter().map(|d| (&d.key, d.occurrence_row.map(|r| row_hex(&r)))).collect::<Vec<_>>()
                ),
                Err(e) => format!("devices_of answered: {e}"),
            };
            return Err(Refusal::new(
                409,
                "membership.invitee_has_no_binding_key",
                format!(
                    "no live device occurrence of the invitee held here carries a \
                     room_binding_xwing_pubkey ({seen}; {} introduction row(s); asked the contact's node: {asked})",
                    introduction.len()
                ),
            ));
        }
        let (_, ids) = self.send_invitation(room, person, &w, voice.as_ref(), rcpt, invitee, &kems, pair, None).await?;
        Ok(ids.into_iter().next().unwrap_or_default())
    }

    /// The sending half of [`Self::invite_with`]: propose `invitee`, and seal
    /// the invitation to each of `kems`. `request_id`: the connect request it
    /// belongs to, carried inside for the receiver's log and record (0.7.7).
    /// Answers the proposal's row and the envelopes' ids.
    #[allow(clippy::too_many_arguments)] // two callers, each with all of it at hand
    async fn send_invitation(
        &self,
        room: &RoomView,
        person: &Writer,
        w: &Writer,
        voice: Option<&Voice>,
        rcpt: [u8; 32],
        invitee: &str,
        kems: &[Vec<u8>],
        pair: bool,
        request_id: Option<&str>,
    ) -> Result<(RowId, Vec<String>), Refusal> {
        let my_kem = match voice {
            Some(v) => v.kem_pub().map_err(store)?,
            None => self.own_binding_pub(person).await?,
        };
        let founding = first_statement(&self.engine, &room.founding)
            .await?
            .unwrap_or_default();
        let (proposal, prow) = self.propose(room, w, voice, invitee).await?;
        let mut members = vec![
            ("t", t("invite")),
            ("room", t(&room.group)),
            ("name", t(room.name.as_deref().unwrap_or(""))),
            ("private", Value::Bool(room.private)),
            ("inviter", t(w.iss())),
            ("inviter_kem", Value::Bytes(my_kem)),
            ("founding", Value::Bytes(founding)),
            ("proposal", Value::Bytes(proposal)),
        ];
        if pair {
            // The person, never the room key the invitation is signed by.
            members.push(("pair_with", t(person.iss())));
        }
        // The inviter's person, the claim the invitee's node reads before it
        // holds the invitation or returns a room key (CC 3.4 rc24: "a sealed
        // invitation the node opened claims so", CIRISServer#1023). Sealed to
        // the invitee alone; an older invitee's node reads known keys only.
        members.push(("inviter_person", t(person.iss())));
        if let Some(id) = request_id {
            // Read by name only: a node before 0.7.7 opens the map and never
            // looks at it.
            members.push(("request_id", t(id)));
        }
        if let Some(v) = voice {
            // The inviting voice's key record: the invitee's door verifies
            // the founding and the proposal against it.
            members.push((
                "inviter_record",
                Value::Bytes(hex::decode(&v.record_statement).map_err(store)?),
            ));
            // The inviting room key's in-room owner binding of THIS node
            // (CIRISServer#962). The answer is addressed to that room key,
            // and the invitee's mailbox routes it only to a link whose node
            // the invitee's store places in the key's room (edge
            // `mail_claim`: `room_of_key` + `node_member`). The invitation
            // gives the invitee the founding and the key's record, so the
            // store knows the key's room; without the binding it then reads
            // this node as NOT standing there, and every link formed after
            // the invitation arrived has this node's claim refused: the
            // answer waited unsent and the invitee was never seated.
            match self.ensure_in_room_binding(v).await {
                Ok(sts) => members.push((
                    "inviter_binding",
                    Value::Array(sts.into_iter().map(Value::Bytes).collect()),
                )),
                Err(r) => tracing::warn!(
                    room = %room.group,
                    refusal = %r,
                    "rooms: the invitation leaves without the inviter's in-room owner binding; the answer may not find this node after a reconnect"
                ),
            }
        } else if let Some(rec) = self.person_record(w.iss()).await? {
            // A public room's inviter is the person: their own `user` key
            // record goes with the invitation, so the invitee's node holds it
            // wherever it reads that person as an owner (kernel 0.6: an owner
            // reading qualifies the owner by their user registration).
            members.push(("inviter_record", Value::Bytes(rec)));
        }
        let pt = cde::encode(&map(members));
        let voices_kv = self.voices().await?;
        if let Err(e) = voices_kv.put_invitation(&row_hex(&prow), &rcpt, &pt).await {
            tracing::warn!(error = %e, room = %room.group, "rooms: the invitation is not kept; a device of the invitee added later will not be sent it");
        }
        let mut ids = Vec::with_capacity(kems.len());
        for kem in kems {
            ids.push(self.send_envelope(rcpt, kem, &pt).await?);
            let _ = voices_kv.set_flag(&format!("inv_sealed/{}/{}", row_hex(&prow), kem_mark(kem))).await;
        }
        self.note(format!(
            "invitation {} carries proposal {} (sealed to {} binding key(s))",
            ids.first().map(String::as_str).unwrap_or_default(),
            row_hex(&prow),
            kems.len()
        ));
        self.note_sent_invitation(&room.group, person.iss(), invitee, &prow).await;
        self.invited_anew(person, room, invitee).await;
        Ok((prow, ids))
    }

    /// The inviter's `membership:proposal:v1` row (persist's
    /// `ask::produce::propose_member`, signed by the inviting voice: the
    /// person in a public room, the person's room key in a private one, with
    /// that key's record as the voice head), put through this node's door and
    /// remembered so the acceptance that answers it can be checked.
    async fn propose(
        &self,
        room: &RoomView,
        w: &Writer,
        voice: Option<&Voice>,
        invitee: &str,
    ) -> Result<(Vec<u8>, RowId), Refusal> {
        let now = now_ms();
        let expires_at_ms = now + PROPOSAL_TTL_MS;
        let head = self.head(&room.group).await?;
        let vhead = voice.map(Voice::head).transpose().map_err(store)?;
        let speaks = self.speaks_as(w, vhead.as_ref()).await?;
        let cites = self.counted_cites(room, &[head]).await?;
        let d = pr::propose_member(
            &w.pen,
            invitee,
            &pr::Proposal {
                kind: GroupKind::Community,
                group: &room.group,
                head: &head,
                role: None,
                asserted_at_ms: now,
                expires_at_ms,
                voice: speaks.room_voice(),
                voice_entries: voice_entries(&cites),
            },
        )
        .map_err(|e| write_failed("membership:proposal (propose_member)", e))?;
        let (row, statement) = self.sign_put(w, &d, "membership:proposal").await?;
        self.voices()
            .await?
            .put_proposal(
                &row_hex(&row),
                &Proposed {
                    room: room.group.clone(),
                    invitee: invitee.to_owned(),
                    expires_at_ms,
                },
            )
            .await
            .map_err(store)?;
        Ok((statement, row))
    }

    /// Send `pt` sealed to `kem` for `rcpt`: one envelope (edge carries a
    /// sealed envelope of at most `MAX_SEALED_LEN`, 48 KiB at edge 9f824c48;
    /// the server no longer splits). Answers the envelope's id.
    async fn send_envelope(&self, rcpt: [u8; 32], kem: &[u8], pt: &[u8]) -> Result<String, Refusal> {
        self.send_one(rcpt, kem, pt).await
    }

    async fn send_one(&self, rcpt: [u8; 32], kem: &[u8], pt: &[u8]) -> Result<String, Refusal> {
        let rk = RecipientKey::from_bytes(kem)
            .map_err(|e| Refusal::new(400, "membership.binding_key_malformed", e.to_string()))?;
        let sealed = Rooms::seal_to(&rk, INVITATION_INFO.as_bytes(), pt)
            .map_err(|e| write_failed("seal_to", e))?;
        if sealed.len() > ciris_edge::mesh::frame::MAX_SEALED_LEN {
            return Err(Refusal::new(
                413,
                ENVELOPE_INVALID,
                format!(
                    "a sealed envelope of {} bytes is past edge's MAX_SEALED_LEN ({})",
                    sealed.len(),
                    ciris_edge::mesh::frame::MAX_SEALED_LEN
                ),
            ));
        }
        let mut id = [0u8; 16];
        id.copy_from_slice(&rand32().map_err(store)?[..16]);
        let m = self.mesh().ok_or_else(|| {
            Refusal::new(503, "membership.no_mesh", "This device isn't connected to the CIRIS network right now, so nothing can be sent. Try again in a moment.")
        })?;
        let g = m.handle().await;
        let h = g
            .as_ref()
            .ok_or_else(|| Refusal::new(503, "membership.no_mesh", "This device isn't connected to the CIRIS network right now, so nothing can be sent. Try again in a moment."))?;
        let len = sealed.len();
        let said_in_it = cde::decode(pt).ok();
        let kind = said_in_it.as_ref().and_then(|v| text_of(v, "t")).unwrap_or_default();
        let (room, key, yes) = said_in_it.as_ref().map(held::about).unwrap_or_default();
        // Kept before it is handed over: edge holds an outstanding envelope
        // in memory only (CIRISServer#962).
        let kept = Outgoing {
            id: hex::encode(id),
            rcpt: hex::encode(rcpt),
            sealed: hex::encode(&sealed),
            kind: kind.clone(),
            expires_ms: now_ms().saturating_add(u64::from(INVITE_TTL_S) * 1000),
            room,
            key,
            yes,
            held_ms: None,
            repeats: 0,
            sent_as: None,
        };
        match self.voices().await {
            Ok(vs) => {
                if let Err(e) = vs.put_outbox(&kept).await {
                    tracing::warn!(envelope = %kept.id, error = %e, "rooms: a sealed envelope was not kept in the outbox; it is not sent again after a restart");
                }
            }
            Err(r) => tracing::warn!(envelope = %kept.id, refusal = %r, "rooms: a sealed envelope was not kept in the outbox; it is not sent again after a restart"),
        }
        h.send_sealed(id, rcpt, INVITE_TTL_S, SealedScope::Stranger, Arc::from(sealed))
            .map_err(|e| Refusal::new(503, "membership.mailbox_unavailable", e.to_string()))?;
        self.handed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(id);
        tracing::info!(
            envelope = %hex::encode(id),
            kind = %kind,
            recipient = %hex::encode(&rcpt[..6]),
            len,
            "rooms: sealed envelope handed to the mesh"
        );
        Ok(hex::encode(id))
    }

    /// Settle the outbox: an envelope edge delivered is done; one a forwarder
    /// holds goes again in a fresh envelope while nothing came of it
    /// (`held`), and is done otherwise; one whose life ended is dropped; one
    /// edge could not route, let expire, or never heard of in this process
    /// (the node restarted with it outstanding) is handed over again, the same
    /// bytes under the same id.
    async fn settle_outbox(&self) {
        let Ok(voices) = self.voices().await else { return };
        let entries = match voices.outbox().await {
            Ok(e) => e,
            Err(e) => {
                tracing::warn!(error = %e, "rooms: the outbox was not read");
                return;
            }
        };
        let now = now_ms();
        let mut entries = entries;
        entries.sort_by_key(|e| mail_rank(&e.kind));
        for mut e in entries {
            let mut id = [0u8; 16];
            let mut rcpt = [0u8; 32];
            let sealed = hex::decode(&e.sealed).unwrap_or_default();
            if hex::decode_to_slice(e.sent_as.as_ref().unwrap_or(&e.id), &mut id).is_err()
                || hex::decode_to_slice(&e.rcpt, &mut rcpt).is_err()
                || sealed.is_empty()
            {
                let _ = voices.drop_outbox(&e.id).await;
                continue;
            }
            let mut outcome = self.inbox.outcome(&id);
            if outcome.as_deref().is_some_and(|o| o != ENVELOPE_RATE_LIMITED) {
                self.rate_waits.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(&id);
            }
            let left_s = e.expires_ms.saturating_sub(now) / 1000;
            let handed = self.handed.lock().unwrap_or_else(std::sync::PoisonError::into_inner).contains(&id);
            // What edge said is in memory only: held before a restart is held.
            if outcome.is_none() && !handed && e.held_ms.is_some() {
                outcome = Some("held".to_owned());
            }
            let mut held_over = false;
            if outcome.as_deref() == Some("held") {
                let mut next = held::next_repeat(&e, left_s);
                if next.is_some() && !self.still_wanted(&e).await {
                    next = None;
                }
                match next {
                    Some(wait) => {
                        let since = match e.held_ms {
                            Some(at) => at,
                            None => {
                                e.held_ms = Some(now);
                                if let Err(err) = voices.put_outbox(&e).await {
                                    tracing::debug!(envelope = %e.id, error = %err, "rooms: that an envelope is held is not kept");
                                }
                                now
                            }
                        };
                        if now.saturating_sub(since) < u64::try_from(wait.as_millis()).unwrap_or(u64::MAX) {
                            continue;
                        }
                        self.send_held_again(voices, e, rcpt, sealed, left_s).await;
                        continue;
                    }
                    None => held_over = true,
                }
            }
            if outcome.as_deref() == Some("delivered") && e.sent_as.is_some() {
                // Whoever asks about it knows it by its first id.
                let mut first = [0u8; 16];
                if hex::decode_to_slice(&e.id, &mut first).is_ok() {
                    self.inbox.it_was(first, "delivered");
                }
            }
            let done = held_over || matches!(outcome.as_deref(), Some("delivered" | ENVELOPE_INVALID));
            if done || left_s == 0 {
                if !done {
                    tracing::info!(envelope = %e.id, kind = %e.kind, last = ?outcome, "rooms: a sealed envelope's life ended undelivered; it is dropped from the outbox");
                }
                let _ = voices.drop_outbox(&e.id).await;
                self.handed.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(&id);
                self.rate_waits.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(&id);
                continue;
            }
            let again = match outcome.as_deref() {
                Some("no_route" | "expired") => true,
                // The receiving node's budget for this link is spent for now.
                Some(ENVELOPE_RATE_LIMITED) => {
                    let mut w = self.rate_waits.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                    let (since, refused) = w.entry(id).or_insert_with(|| (std::time::Instant::now(), 0));
                    let due = since.elapsed() >= rate_limited_wait(*refused);
                    if due {
                        *since = std::time::Instant::now();
                        *refused = refused.saturating_add(1);
                    }
                    due
                }
                // Edge still has it, unless an earlier process handed it over.
                None => !handed,
                Some(_) => false,
            };
            if !again {
                continue;
            }
            let Some(m) = self.mesh() else { continue };
            let g = m.handle().await;
            let Some(h) = g.as_ref() else { continue };
            self.inbox.forget_outcome(&id);
            let ttl = u32::try_from(left_s).unwrap_or(INVITE_TTL_S).clamp(1, INVITE_TTL_S);
            match h.send_sealed(id, rcpt, ttl, SealedScope::Stranger, Arc::from(sealed)) {
                Ok(()) => {
                    self.handed.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(id);
                    tracing::info!(
                        envelope = %e.id,
                        kind = %e.kind,
                        last = ?outcome,
                        after_restart = !handed,
                        ttl_s = ttl,
                        "rooms: a sealed envelope from the outbox was handed to the mesh again"
                    );
                }
                Err(err) => tracing::info!(envelope = %e.id, error = %err, "rooms: an outbox envelope was not handed over; tried again on the next pass"),
            }
        }
    }

    /// Send a held envelope again: the same sealed bytes in a fresh envelope (a
    /// mail node passes one id on once). See `held`.
    async fn send_held_again(&self, voices: &Voices, mut e: Outgoing, rcpt: [u8; 32], sealed: Vec<u8>, left_s: u64) {
        let Some(m) = self.mesh() else { return };
        let g = m.handle().await;
        let Some(h) = g.as_ref() else { return };
        let Ok(fresh) = rand32() else { return };
        let mut id = [0u8; 16];
        id.copy_from_slice(&fresh[..16]);
        let last = e.sent_as.replace(hex::encode(id)).unwrap_or_else(|| e.id.clone());
        e.repeats += 1;
        e.held_ms = None;
        // Kept first: after a restart it is this one that is handed over.
        if let Err(err) = voices.put_outbox(&e).await {
            tracing::info!(envelope = %e.id, error = %err, "rooms: a held envelope is not sent again now; tried on the next pass");
            return;
        }
        let ttl = u32::try_from(left_s).unwrap_or(INVITE_TTL_S).clamp(1, INVITE_TTL_S);
        match h.send_sealed(id, rcpt, ttl, SealedScope::Stranger, Arc::from(sealed)) {
            Ok(()) => {
                self.handed.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(id);
                let mut old = [0u8; 16];
                if hex::decode_to_slice(&last, &mut old).is_ok() {
                    self.handed.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(&old);
                }
                tracing::info!(
                    envelope = %e.id,
                    again_as = %hex::encode(id),
                    kind = %e.kind,
                    recipient = %hex::encode(&rcpt[..6]),
                    time = e.repeats,
                    "rooms: a mail node held this envelope and nothing came of it; it goes again in a fresh one"
                );
            }
            // Not handed: the next pass hands it over, as after a restart.
            Err(err) => tracing::info!(envelope = %e.id, error = %err, "rooms: a held envelope was not handed over again; tried on the next pass"),
        }
    }

    /// Read every delivered envelope: invitations go to the person's inbox,
    /// answers to a room this node invited from are acted on (the joiner is
    /// admitted and granted the current key). `person` is this node's owner.
    pub async fn read_mail(&self, person: &Writer) -> Result<(), Refusal> {
        self.mail_pass(person).await.map(|_| ())
    }

    /// [`Self::read_mail`], answering what the pass found: the envelopes
    /// read and the claims still waiting for a challenge (the mail loop
    /// polls sooner while either is non-zero).
    pub async fn mail_pass(&self, person: &Writer) -> Result<MailPass, Refusal> {
        let waited = std::time::Instant::now();
        let _one = self.mail_lock.lock().await;
        self.mail_pass_held(person, waited.elapsed()).await
    }

    /// A read route's mail read when no mail loop runs: read the mail only
    /// when no pass is running; otherwise answer from what is held.
    /// `false`: a pass was running.
    pub async fn read_mail_if_idle(&self, person: &Writer) -> Result<bool, Refusal> {
        let Ok(_one) = self.mail_lock.try_lock() else {
            return Ok(false);
        };
        self.mail_pass_held(person, std::time::Duration::ZERO).await.map(|_| true)
    }

    async fn mail_pass_held(&self, person: &Writer, lock_wait: std::time::Duration) -> Result<MailPass, Refusal> {
        // On the heap, as each large step below: what they hold while they wait is
        // hundreds of kilobytes, and it was copied onto the stack of every caller. An
        // unoptimised build overflowed 8 MiB in the middle of an answer.
        pass_steps::of_pass(Box::pin(self.mail_pass_timed(person, lock_wait))).await
    }

    async fn mail_pass_timed(&self, person: &Writer, lock_wait: std::time::Duration) -> Result<MailPass, Refusal> {
        let t0 = std::time::Instant::now();
        let before = self.carried.counts();
        let read = Box::pin(self.read_mail_locked(person)).await?;
        let t_mail = t0.elapsed();
        if read > 0 {
            // Rows that just arrived may carry a member's or a contact's
            // route: the nodes this one needs are named to edge now. Only then:
            // it looks up every device of every room, and while a room of
            // fourteen took somebody in, that was half of each pass (#1121).
            if self.carried.take_node_named() {
                let _ = self.want_needed_peers("mail_read").await;
                pass_steps::mark("want_peers");
            }
            self.note_mutual_contacts(person.iss()).await;
            pass_steps::mark("mutual_contacts");
        }
        let t1 = std::time::Instant::now();
        // Rev 14: the admitted-row hook rides the mail pass (persist's
        // statements-since cursor) until edge names an admission event.
        let admitted = match Box::pin(self.admitted_pass()).await {
            Ok(n) => n,
            Err(r) => {
                self.note(format!("admitted-row pass refused: {r}"));
                0
            }
        };
        let t_admitted = t1.elapsed();
        pass_steps::mark("admitted");
        // A resignation still owed for a room left on this device is signed
        // as soon as it can be (CIRISServer#1071).
        self.finish_leaves(person).await;
        pass_steps::mark("finish_leaves");
        let t2 = std::time::Instant::now();
        self.learn_names().await;
        let t_names = t2.elapsed();
        pass_steps::mark("learn_names");
        // An invitation crossing this person's own new chat is settled by
        // the pass that has the pen: the read routes open none. After EVERY
        // pass, not only one that read mail, so an answer that failed is
        // tried again at the next pass (before 0.7.6 every read retried it).
        // `mail_lock` is held by this pass; `answer` takes its own locks,
        // never the mail lock.
        self.settle_pair_races(person.iss(), person).await;
        pass_steps::mark("pair_races");
        if read > 0 || admitted > 0 {
            // An invitation kept, a name learned, a room marked: none of them
            // is a statement, and the lists show them.
            crate::shared_read::changed();
        }
        let total = t0.elapsed();
        // A slow pass names where its time went (owner's phone 2026-12-21:
        // list routes waited 10 to 30 s and no log line said on what).
        if total >= std::time::Duration::from_secs(1) || lock_wait >= std::time::Duration::from_secs(1) {
            let now = self.carried.counts();
            tracing::warn!(
                total_ms = total.as_millis() as u64,
                lock_wait_ms = lock_wait.as_millis() as u64,
                mail_ms = t_mail.as_millis() as u64,
                envelopes = read,
                admitted_ms = t_admitted.as_millis() as u64,
                admitted_rows = admitted,
                names_ms = t_names.as_millis() as u64,
                put = now.put - before.put,
                held = now.held - before.held,
                grants = now.grants - before.grants,
                steps = %pass_steps::line(),
                "rooms: a slow mail pass"
            );
        }
        // Mail that waits for the other side's budget counts as waiting: the
        // next pass is what hands it over again.
        let refused = self.rate_waits.lock().unwrap_or_else(std::sync::PoisonError::into_inner).len();
        Ok(MailPass { read, waiting: self.bindings.unchallenged().len() + self.bindings.pending_count() + refused })
    }

    async fn read_mail_locked(&self, person: &Writer) -> Result<usize, Refusal> {
        // The person's device occurrence (its room-binding key) is published
        // once; a failure is logged and the mail is still read.
        if let Err(r) = self.ensure_device_occurrence(person).await {
            tracing::warn!(refusal = %r, "rooms: the person's device occurrence was not published");
        }
        if let Err(r) = self.ensure_federation_device_occurrence(person).await {
            tracing::warn!(refusal = %r, "rooms: the person's device occurrence was not placed at federation");
        }
        if let Err(r) = self.second_key_when_due(person).await {
            tracing::info!(refusal = %r, "device keys: this device's second key is not given up yet; tried again");
        }
        pass_steps::mark("own_device");
        self.answer_for(person.iss()).await?;
        pass_steps::mark("answer_for");
        self.settle_outbox().await;
        pass_steps::mark("outbox");
        let mail = self.inbox.take();
        let read = mail.len();
        if mail.is_empty() {
            self.settle_waiting_answers(person).await;
            pass_steps::mark("waiting_answers");
            self.advance_bindings(person).await;
            pass_steps::mark("bindings");
            return Ok(0);
        }
        let voices = self.voices().await?;
        let mine = identity_ref_thumbprint(person.iss());
        let own_node = self.mesh().and_then(|m| identity_ref_thumbprint(m.key_id()));
        let all = voices.all().await.map_err(store)?;
        for (rcpt, bytes) in mail {
            // The keys the envelope may be sealed to. Addressed to the
            // person: the person's binding key, or (0.6.7, CIRISServer#962)
            // one of the person's room keys here, for mail that is FOR a
            // room key not seated yet and so cannot be routed to it.
            // Addressed to this node (CIRISServer#1073): mail for one of
            // this node's room keys that is not seated yet; every room key
            // held here is tried.
            let mut sks = Vec::new();
            if Some(rcpt) == mine || Some(rcpt) == own_node {
                sks.push(voices.binding(person.iss()).await.map_err(store)?);
                for v in all.iter().filter(|v| v.person == person.iss()) {
                    if let Ok(sk) = v.xwing() {
                        sks.push(sk);
                    }
                }
            } else {
                for v in &all {
                    if v.writer().await.map_err(store)?.pen.kid == rcpt {
                        sks.push(v.xwing().map_err(store)?);
                    }
                }
                if sks.is_empty() && self.pass_to_own_devices(person.iss(), &all, rcpt, &bytes).await {
                    continue;
                }
                if sks.is_empty() {
                    tracing::info!(recipient = %hex::encode(&rcpt[..6]), "rooms: an envelope for a key this node no longer holds");
                    continue;
                }
            }
            let Some(pt) = sks
                .iter()
                .find_map(|sk| Rooms::open_sealed(sk, INVITATION_INFO.as_bytes(), &bytes).ok())
            else {
                tracing::info!(
                    recipient = %hex::encode(&rcpt[..6]),
                    to_person = Some(rcpt) == mine,
                    keys_tried = sks.len(),
                    len = bytes.len(),
                    "rooms: an envelope did not open"
                );
                continue;
            };
            let Ok(v) = cde::decode(&pt) else {
                tracing::info!(len = bytes.len(), "rooms: an envelope opened but did not decode");
                continue;
            };
            // One line per envelope read (CIRISServer#961, #962: an envelope
            // that was delivered and then not acted on left no trace).
            tracing::info!(
                kind = %text_of(&v, "t").unwrap_or_default(),
                room = %text_of(&v, "room").unwrap_or_default(),
                len = bytes.len(),
                to_person = Some(rcpt) == mine,
                "rooms: envelope read"
            );
            pass_steps::mark("open");
            let kind = text_of(&v, "t");
            // These two name a node only by a row that was not held (`admit_carried`).
            if !matches!(kind.as_deref(), Some("rows" | "binding")) {
                self.carried.a_node_may_be_named();
            }
            match kind.as_deref() {
                Some("invite") => {
                    // One that could not be saved said so in the log; the
                    // rest of the mail is still read (0.7.7: it was lost).
                    let _ = Box::pin(self.hold_invitation(person.iss(), &v, &pt, "mail")).await;
                    pass_steps::mark("invite");
                }
                Some("rows") => {
                    if let Some(Value::Array(sts)) = v.get_text("rows") {
                        for st in sts.iter().filter_map(Value::as_bytes) {
                            self.admit_carried(st, "a carried row (binding)").await;
                            self.note_in_room_binding(st);
                        }
                    }
                    pass_steps::mark("rows");
                }
                Some("binding") => {
                    if let Err(e) = Box::pin(self.on_binding(person, &v)).await {
                        self.note(format!("binding flow not acted on: {e}"));
                    }
                }
                Some("propose") => match Box::pin(self.on_propose(&v)).await {
                    Ok(()) => self.note(format!(
                        "proposal for {} accepted by its room key",
                        text_of(&v, "room").unwrap_or_default()
                    )),
                    Err(e) => self.note(format!("proposal not accepted: {e}")),
                },
                Some("answer") => match Box::pin(self.on_answer(person, &v)).await {
                    Ok(()) => {
                        self.connect_answered(&v).await;
                        self.note(format!("answer for {} acted on", text_of(&v, "room").unwrap_or_default()));
                    }
                    Err(e) => self.note(format!("answer not acted on: {e}")),
                },
                Some(wake_mail::LETTER) => {
                    if let Err(e) = self.on_handles_letter(&v).await {
                        tracing::info!(why = %e, "wake: a letter with handles was not taken");
                    }
                }
                _ => {}
            }
            pass_steps::mark("acted_on");
        }
        // Before the challenges: a claim heard again now is challenged now.
        self.settle_waiting_answers(person).await;
        pass_steps::mark("waiting_answers");
        self.advance_bindings(person).await;
        pass_steps::mark("bindings");
        // The mail just read may have seated a room key of this node: its
        // claim is made again now, not on the next pass.
        if let Err(r) = self.answer_for(person.iss()).await {
            tracing::debug!(refusal = %r, "rooms: the mailbox claim after the mail pass was not made");
        }
        pass_steps::mark("answer_for");
        // The owner's display name goes into rooms that lack it: after a
        // name was stated, at boot, and when mail may have seated them.
        crate::room_mail::now_is_met();
        // Not during a call: six rooms took 15 s of the pass on a phone, and every
        // word of the call that was being joined waited behind them (2026-12-28).
        let owed = self.names_dirty.swap(false, std::sync::atomic::Ordering::Relaxed) || read > 0;
        if owed && self.in_a_call() {
            self.names_dirty.store(true, std::sync::atomic::Ordering::Relaxed);
        } else if owed {
            self.publish_name(person).await;
            pass_steps::mark("publish_name");
        }
        Ok(read)
    }

    /// Hold an invitation whose plaintext `pt` (decoded as `v`) reached this
    /// node, from the mailbox or passed by another device of the person
    /// (formal/held_invitation). It is listed only when its proposal names
    /// THIS person (the envelope is unsigned: without the check, whoever
    /// knows a device's binding key seals it an invitation made to someone
    /// else, `HeldInvitation_nocheck`), and not once this device answered it
    /// or holds a voice in the room. Answers whether it is held now, and why
    /// not. [`Self::hold_invitation`] (`rooms/connect.rs`) calls it and says in
    /// the log what came of it.
    async fn hold_invitation_checked(&self, person: &str, v: &Value, pt: &[u8], by: &str) -> Result<Shown, Refusal> {
        use crate::connect_requests::reason;
        let voices = self.voices().await?;
        let room = text_of(v, "room").unwrap_or_default();
        let founding = bytes_of(v, "founding").unwrap_or_default();
        let proposal = bytes_of(v, "proposal").unwrap_or_default();
        let Some(proposal_row) = RowId::of_statement(&proposal) else {
            self.note("an invitation without a proposal row, not held".into());
            return Ok(Shown::No(reason::IN_NOT_READABLE));
        };
        let proposed_at = match rows::decode_statement(&proposal) {
            Ok(r) if r.sub == person => r.asserted_at_ms,
            Ok(r) => {
                tracing::warn!(room = %room, invitee = %r.sub, by,
                    "rooms: an invitation whose proposal names another person was not held");
                return Ok(Shown::No(reason::IN_FOR_SOMEONE_ELSE));
            }
            Err(e) => {
                tracing::warn!(room = %room, error = e, by, "rooms: an invitation whose proposal does not read was not held");
                return Ok(Shown::No(reason::IN_NOT_READABLE));
            }
        };
        // CC 3.4 rc24 (CIRISServer#1023): "A node returns no room key to a
        // sealed invitation that claims a refused peer", and none of that
        // room's rows is ever addressed to it. Not held, nothing answered,
        // nothing said to the sender. A wait is held as today and answered
        // by nobody until the person presses accept (which asks again).
        let claims = invitation_claims_of(v);
        let mut shown = Shown::Yes;
        match crate::peer_block::gate_claims(&self.engine, &claims).await {
            crate::peer_block::ClaimGate::Take => {}
            crate::peer_block::ClaimGate::Refused { .. } => {
                crate::peer_block::count_invitation_refused();
                tracing::info!(room = %room, by, "rooms: an invitation that claims a refused peer is not held (CC 3.4)");
                return Ok(Shown::No(reason::IN_BLOCKED));
            }
            crate::peer_block::ClaimGate::Waiting(rows) => {
                shown = Shown::Waits(reason::IN_WAITS_ON_DETAILS);
                tracing::info!(room = %room, by, waits_on = rows.len(), "rooms: an invitation is held; whether its inviter is refused waits");
                voices.set_flag(&format!("inv_refusal_waits/{room}")).await.map_err(store)?;
            }
            crate::peer_block::ClaimGate::Unreadable(e) => {
                tracing::warn!(room = %room, by, error = %e, "rooms: an invitation is held; whether its inviter is refused does not read (it is asked again at accept)");
            }
        }
        // Held or not: one rule, in one place (`invitation_is_held`,
        // CIRISServer#1071).
        let inviter = text_of(v, "inviter").unwrap_or_default();
        if !self
            .invitation_is_held(voices, &room, person, &row_hex(&proposal_row), &inviter, proposed_at, v.get_text("pair_with").is_some())
            .await?
        {
            let declined = voices.declined_inviter(&room).await.map_err(store)?.is_some_and(|d| d == inviter);
            return Ok(Shown::No(if declined { reason::IN_DECLINED_BEFORE } else { reason::IN_ANSWERED_BEFORE }));
        }
        let says = text_of(v, "pair_with").or_else(|| text_of(v, "inviter_person"));
        if !self.has_room_for_an_invitation(&room, says.as_deref()).await? {
            return Ok(Shown::No(reason::IN_TOO_MANY));
        }
        // The same invitation again (the sender's later send of it) keeps the
        // time it first came: the list shows one invitation, not a newer one.
        let received_at_ms = voices
            .invites()
            .await
            .map_err(store)?
            .into_iter()
            .find(|i| i.room == room && i.proposal_row == row_hex(&proposal_row))
            .map_or_else(now_ms, |i| i.received_at_ms);
        // The carried rows (the inviting voice's record, the founding, the
        // proposal) go through the door like any row, in that order.
        for (what, st) in [
            ("the inviter's key record", bytes_of(v, "inviter_record").unwrap_or_default()),
            ("the founding", founding.clone()),
            ("the proposal", proposal.clone()),
        ] {
            self.admit_carried(&st, what).await;
        }
        // The inviter's in-room owner binding places the inviter's node in
        // the room for this node's mailbox (CIRISServer#962): held before
        // the answer is sent.
        if let Some(Value::Array(ob)) = v.get_text("inviter_binding") {
            for st in ob.iter().filter_map(Value::as_bytes) {
                self.admit_carried(st, "the inviter's owner binding (room scope)").await;
                self.note_in_room_binding(st);
            }
        }
        let inv = Invitation {
            room: room.clone(),
            name: text_of(v, "name"),
            private: matches!(v.get_text("private"), Some(Value::Bool(true))),
            inviter: text_of(v, "inviter").unwrap_or_default(),
            inviter_kem: hex::encode(bytes_of(v, "inviter_kem").unwrap_or_default()),
            founding: hex::encode(founding),
            proposal_row: row_hex(&proposal_row),
            received_at_ms,
            pair_with: text_of(v, "pair_with"),
            inviter_person: text_of(v, "inviter_person"),
            claims,
        };
        tracing::info!(room = %inv.room, by, "rooms: an invitation arrived");
        voices.put_invite(&inv).await.map_err(store)?;
        self.tell_asked();
        // Kept whole, so this device can pass it to a later device of the
        // person (CIRISServer#982).
        if let Err(e) = voices.kv.put(format!("invite_pt/{room}").as_bytes(), pt).await {
            tracing::warn!(error = %e, room = %room, "rooms: the invitation's text is not kept; it cannot be passed to another device");
        }
        Ok(shown)
    }

    /// The invitations this node holds and has not answered, each with the
    /// length of its kept text: what it can pass to another device of its
    /// person (formal/held_invitation: only unanswered ones are passed).
    ///
    /// # Errors
    /// The sealed store.
    pub async fn passable_invitations(&self) -> Result<Vec<(String, usize)>, Refusal> {
        let voices = self.voices().await?;
        let mut out = Vec::new();
        for inv in voices.invites().await.map_err(store)? {
            if let Ok(Some(pt)) = voices.kv.get(format!("invite_pt/{}", inv.room).as_bytes()).await {
                out.push((inv.room, pt.len()));
            }
        }
        Ok(out)
    }

    /// A part of a held invitation's text.
    ///
    /// # Errors
    /// The sealed store.
    pub async fn invitation_part(&self, room: &str, offset: usize, max: usize) -> Result<Option<Vec<u8>>, Refusal> {
        let voices = self.voices().await?;
        if !voices.invites().await.map_err(store)?.iter().any(|i| i.room == room) {
            return Ok(None);
        }
        let Some(pt) = voices.kv.get(format!("invite_pt/{room}").as_bytes()).await.map_err(store)? else {
            return Ok(None);
        };
        Ok(Some(pt.iter().skip(offset).take(max).copied().collect()))
    }

    /// Whether this node already holds, or has dealt with, the invitation
    /// to `room` (so it asks no other device for it).
    ///
    /// # Errors
    /// The sealed store.
    pub async fn invitation_settled(&self, room: &str) -> Result<bool, Refusal> {
        let voices = self.voices().await?;
        Ok(voices.invites().await.map_err(store)?.iter().any(|i| i.room == room)
            || voices.flag(&format!("inv_done/{room}")).await.map_err(store)?
            || voices.get(room).await.map_err(store)?.is_some())
    }

    /// Another device of the person is about to answer the invitation to
    /// `room` (formal/held_invitation `Inv_OneAnswer`; CC 3.1.3.1: two
    /// opposite replies by one invitee are contested and neither counts).
    /// Yields unless THIS device is answering it or already did: the
    /// invitation is no longer listed here. Answers whether it yielded.
    ///
    /// # Errors
    /// The sealed store.
    pub async fn yield_invitation_answer(&self, room: &str) -> Result<bool, Refusal> {
        let voices = self.voices().await?;
        if voices.flag(&format!("inv_claim/{room}")).await.map_err(store)? {
            return Ok(false);
        }
        // It said yes before 0.7.8, which kept no such mark for a yes it gave by
        // itself: it holds a key in the room, and did not leave it.
        if let Some(v) = voices.get(room).await.map_err(store)? {
            if !self.left_here(room, &v.person).await && !self.seat_ended_here(room, &v.person).await {
                return Ok(false);
            }
        }
        voices.set_flag(&format!("inv_done/{room}")).await.map_err(store)?;
        if let Some(inv) = voices.invites().await.map_err(store)?.into_iter().find(|i| i.room == room) {
            voices.put_answered_proposal(room, &inv.proposal_row).await.map_err(store)?;
        }
        voices.drop_invite(room).await.map_err(store)?;
        let _ = voices.kv.delete(format!("invite_pt/{room}").as_bytes()).await;
        Ok(true)
    }

    /// This device is answering the invitation to `room` (set before the
    /// person's other devices are asked to yield).
    ///
    /// # Errors
    /// The sealed store.
    pub async fn claim_invitation_answer(&self, room: &str, on: bool) -> Result<(), Refusal> {
        let voices = self.voices().await?;
        let k = format!("flag/inv_claim/{room}");
        if on {
            voices.kv.put(k.as_bytes(), b"1").await.map_err(store)?;
        } else {
            let _ = voices.kv.delete(k.as_bytes()).await;
        }
        Ok(())
    }

    /// An invitation's text passed by another device of `person`: held here
    /// under the same checks as one from the mailbox.
    ///
    /// # Errors
    /// The sealed store; the door's.
    pub async fn take_passed_invitation(&self, person: &str, pt: &[u8]) -> Result<bool, Refusal> {
        let Ok(v) = cde::decode(pt) else {
            return Ok(false);
        };
        if text_of(&v, "t").as_deref() != Some("invite") {
            return Ok(false);
        }
        self.hold_invitation(person, &v, pt, "the person's other device").await
    }

    /// Whether a carried statement may go to the door: anything that is not
    /// an `identity:occurrence`, and an occurrence only when
    /// - every row it cites (a `refs` member whose path contains `cites`) is
    ///   a row held here, and
    /// - its author is the identity it names, and
    /// - it is the identity's own voice signed by a live key of that
    ///   identity (its own key, or a live device of it held here), or the
    ///   occurrence key's own voice over a row this node already holds.
    async fn carried_occurrence_ok(&self, st: &[u8], what: &str) -> bool {
        let Ok(r) = rows::decode_statement(st) else { return true };
        if r.family != ciris_persist::federation::edition2::occurrence::OCCURRENCE_FAMILY {
            return true;
        }
        let refuse = |why: &str| {
            tracing::warn!(what, row = %row_hex(&r.row_id), why, "rooms: a carried occurrence was not put");
            false
        };
        // Every row it cites is a ROW held here. A later device's room-key
        // placement is an occurrence too, and it cites rows the room
        // already holds.
        let dir = self.engine.federation_directory();
        for n in r.names.iter().filter(|n| n.role.contains("cites")) {
            if !matches!(
                rows::load_row(dir.as_ref(), &n.row).await,
                Ok(rows::Loaded::Row(_) | rows::Loaded::NotPresentable { .. })
            ) {
                return refuse("it cites a row not held here");
            }
        }
        let Some(identity) = r.payload.get_text("identity_key_id").and_then(Value::as_text).map(str::to_owned) else {
            return refuse("it names no identity");
        };
        if r.author.as_deref().is_some_and(|a| a != identity) {
            return refuse("its author is not the identity it names");
        }
        let signer = identity_ref(&r.kid);
        if r.iss == identity {
            // The identity's own voice: its own key, or a live key of it.
            if signer == identity {
                return true;
            }
            let live = seats::devices_of(dir.as_ref(), &identity, false, ciris_persist::ask::seats::Reader::of_keys(crate::rooms::own_keys().as_ref()))
                .await
                .map(|ds| ds.iter().any(|d| d.key == signer))
                .unwrap_or(false);
            if live {
                return true;
            }
            // The key being ADDED signing as the identity (a later device's
            // room key cosigning its own placement under the voice): its
            // proof of possession, admissible only over a row this node
            // already holds, like the occurrence key's own voice below.
            let added = r.payload.get_text("occurrence_key_id").and_then(Value::as_text) == Some(signer.as_str());
            if added && !matches!(rows::load_row(dir.as_ref(), &r.row_id).await, Ok(rows::Loaded::Absent) | Err(_)) {
                return true;
            }
            if added {
                let mut g = deferred_voices().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                let now = std::time::Instant::now();
                g.retain(|_, (_, at)| now.duration_since(*at) < std::time::Duration::from_secs(600));
                if g.len() < 256 {
                    g.insert(r.row_id.0, (st.to_vec(), now));
                }
                tracing::debug!(what, row = %row_hex(&r.row_id), "rooms: the added key's voice came before the identity's; kept until it does");
                return false;
            }
            return refuse("its signer is no live key of the identity it names");
        }
        // The occurrence key's own voice (its proof of possession): only
        // over a row already held here, signed by the key it names.
        let occurrence = r.payload.get_text("occurrence_key_id").and_then(Value::as_text);
        if occurrence != Some(r.iss.as_str()) || signer != r.iss {
            return refuse("it is neither the identity's voice nor the occurrence key's own");
        }
        // Held in any form: the identity's voice alone is not presentable
        // as a row yet, and that is exactly the state this voice completes.
        if matches!(rows::load_row(dir.as_ref(), &r.row_id).await, Ok(rows::Loaded::Absent) | Err(_)) {
            // Carried rows arrive in no fixed order: kept (bounded, for ten
            // minutes) and put when the identity's voice over the same row
            // is, never before.
            let mut g = deferred_voices().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let now = std::time::Instant::now();
            g.retain(|_, (_, at)| now.duration_since(*at) < std::time::Duration::from_secs(600));
            if g.len() < 256 {
                g.insert(r.row_id.0, (st.to_vec(), now));
            }
            tracing::debug!(what, row = %row_hex(&r.row_id), "rooms: the occurrence key's voice came before the identity's; kept until it does");
            return false;
        }
        true
    }

    /// A carried row through the door; an answer that is not a row is noted.
    async fn admit_carried(&self, st: &[u8], what: &str) -> Option<RowId> {
        if st.is_empty() {
            return None;
        }
        // Held already, byte for byte: nothing is judged again. Each member who
        // says yes to somebody new sends what the others said too, so most of
        // what comes in a room of many is here already (#1121).
        let held = self.is_held(st).await;
        // A carried `identity:occurrence` is put only when it could count
        // (CC 3.3.6: an occurrence is signed by a live roster key of the
        // identity it names, and carries the occurrence key's own statement).
        if !held && !self.carried_occurrence_ok(st, what).await {
            return None;
        }
        // The occurrence key's own voice that came before the identity's
        // was kept (`carried_occurrence_ok`): once the identity's voice is
        // put, it follows.
        let waiting = RowId::of_statement(st).and_then(|id| {
            deferred_voices().lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(&id.0)
        });
        if held && waiting.is_none() {
            return RowId::of_statement(st);
        }
        if !held {
            match self.engine.put_edition2_statement(st, None).await {
                Ok(out) => {
                    if !matches!(
                        out,
                        ciris_persist::federation::edition2::ingest::StatementOutcome::Row { .. }
                            | ciris_persist::federation::edition2::ingest::StatementOutcome::KeyPlane { .. }
                    ) {
                        self.note(format!("{what}: the door answered {out:?}"));
                    }
                    self.carried.was_put(st);
                }
                Err(e) => self.note(format!("{what}: the door refused: {e}")),
            }
        }
        if let Some((dv, _)) = waiting {
            if let Err(e) = self.engine.put_edition2_statement(&dv, None).await {
                self.note(format!("{what}: the occurrence key's kept voice: the door refused: {e}"));
            }
        }
        self.wake().await;
        RowId::of_statement(st)
    }

    /// A public room's self-join. Refused, and no self-admit path is built:
    /// for 1.0 a public room admits only by INVITATION (a member vouches: the
    /// member's proposal plus the person's acceptance, counted). Open
    /// self-join was cut (the project lead's ruling, rev 8).
    pub async fn join_public(
        &self,
        _room: &RoomView,
        _person: &Writer,
    ) -> Result<String, Refusal> {
        Err(Refusal::new(
            409,
            "membership.join_by_vouch_only",
            "You can't join this room on your own. A member has to vouch for you first.",
        ))
    }

    /// The invitations held for the person.
    pub async fn invitations(&self) -> Result<Vec<Invitation>, Refusal> {
        self.voices().await?.invites().await.map_err(store)
    }

    /// What a held invitation claims about its inviter (CC 3.4 rc24): the
    /// claims read when it was opened, or, for one held before 0.7.7, its
    /// stored fields: the person of a chat of two, the inviting voice, and
    /// the node the inviting room key reaches through the in-room binding
    /// the invitation carried.
    pub async fn invitation_claims(&self, inv: &Invitation) -> Vec<String> {
        if !inv.claims.is_empty() {
            return inv.claims.clone();
        }
        let mut out: Vec<String> = inv.pair_with.iter().cloned().collect();
        if !inv.inviter.is_empty() {
            out.push(inv.inviter.clone());
        }
        if let Some(node) = self.node_of_room_key(&inv.room, &inv.inviter).await {
            out.push(node);
        }
        out
    }

    /// Accept (or decline) an invitation. Accepting signs a
    /// `membership:acceptance:v1` row naming the inviter's proposal (in a
    /// private room under a fresh room key of the person's), and the answer
    /// envelope carries it with that key's record and the person's owner
    /// binding at the room's scope.
    pub async fn answer(&self, person: &Writer, room: &str, accept: bool) -> Result<String, Refusal> {
        let voices = self.voices().await?;
        let inv = voices
            .invites()
            .await
            .map_err(store)?
            .into_iter()
            .find(|i| i.room == room)
            .ok_or_else(|| Refusal::new(404, "membership.invite_not_found", room.to_owned()))?;
        self.answer_as(person, inv, accept).await
    }

    /// [`Self::answer`] to exactly `inv`.
    async fn answer_as(&self, person: &Writer, inv: Invitation, accept: bool) -> Result<String, Refusal> {
        let voices = self.voices().await?;
        let room = inv.room.as_str();
        // A yes looks for this person's room key and mints one where there is
        // none. Both may say it in the same moment, the person's own "open the
        // chat" and the settling of a chat both began: each minted a key, one of
        // them was kept, and the inviter let the other one in (Agent,
        // 2026-12-28). The second finds the first one's key. A no takes no
        // turn: leaving a room says it from inside a yes.
        let turn = accept.then(|| {
            Arc::clone(self.yeses.lock().unwrap_or_else(std::sync::PoisonError::into_inner).entry(room.to_owned()).or_default())
        });
        let _turn = match &turn {
            Some(t) => Some(t.lock().await),
            None => None,
        };
        if accept {
            // CC 3.4 rc24 (CIRISServer#1023): no room key, no acceptance, to an
            // invitation that claims a refused peer. Every accept passes here:
            // the inbox's accept, a chat of two opened back
            // (`communities::start_chat`), the pair-race settle. The
            // invitation stays held (a refusal drops nothing held); a decline
            // still answers it.
            let claims = self.invitation_claims(&inv).await;
            match crate::peer_block::gate_claims(&self.engine, &claims).await {
                crate::peer_block::ClaimGate::Take => {}
                crate::peer_block::ClaimGate::Refused { .. } => {
                    return Err(said(
                        409,
                        "block.inviter_refused",
                        "You blocked the person who sent this invitation. Unblock them to accept it, or decline it.",
                        format!("{room}: the invitation claims a peer this node refuses (CC 3.4)"),
                    ));
                }
                crate::peer_block::ClaimGate::Waiting(rows) => {
                    return Err(said(
                        409,
                        "block.refusal_undecided",
                        "This device can't tell yet whether you blocked the person who sent this. Try again shortly.",
                        format!("{room}: whether the inviter is refused waits on rows {}", rows.join(",")),
                    ));
                }
                crate::peer_block::ClaimGate::Unreadable(e) => {
                    return Err(said(
                        503,
                        "block.refusal_unreadable",
                        "This device couldn't check whether you blocked the person who sent this. Nothing was sent.",
                        format!("{room}: {e}"),
                    ));
                }
            }
            if inv.private {
                // Read again when the inviter proposes the room key
                // (`on_propose`): a block made in between stops the seat.
                let _ = voices
                    .kv
                    .put(format!("accepted_claims/{room}").as_bytes(), &serde_json::to_vec(&claims).unwrap_or_default())
                    .await;
            }
            self.public_rooms_gate(inv.private, "accept an invitation to a public room")?;
            // A room this person left here: the new acceptance is a new
            // room key, by a new admission (CC 3.1.3.2, CIRISServer#1071).
            self.rejoin_after_leave(room, person.iss()).await?;
            // Accepting clears an earlier decline in this room.
            let _ = self.voices().await?.kv.delete(format!("inv_declined/{room}").as_bytes()).await;
        }
        let rcpts = self.answer_rcpts(room, &inv.inviter).await?;
        let kem = hex::decode(&inv.inviter_kem).map_err(store)?;
        let mut members = vec![
            ("t", t("answer")),
            ("room", t(room)),
            ("accept", Value::Bool(accept)),
        ];
        if accept && inv.private {
            // Kernel 0.6 (CC 3.1.3.2, strict): a widening seats a key only
            // through THAT key's acceptance of a proposal naming it. The
            // invitation's proposal names the person; the seat is a fresh room
            // key the inviter cannot know yet. So the answer offers the room
            // key (its record, its in-room owner binding of this node, the
            // binding claim) and carries no acceptance; the inviter proposes
            // the room key (`t: "propose"`), and this node's room key accepts
            // that proposal ([`Self::on_propose`]), which the inviter widens.
            let existing = voices.get(room).await.map_err(store)?;
            let v = match existing {
                Some(v) => v,
                None => self.new_voice_for(person.iss(), Some(room), now_ms(), &[0; 32]).await?.0,
            };
            let w = v.writer().await.map_err(store)?;
            members.push(("record", Value::Bytes(hex::decode(&v.record_statement).map_err(store)?)));
            members.push(("joiner", t(w.iss())));
            members.push(("keyed", Value::Bool(true)));
            if let Some(pr_) = self.person_record(person.iss()).await? {
                members.push(("person_record", Value::Bytes(pr_)));
            }
            let ob = self.ensure_in_room_binding(&v).await?;
            members.push(("owner_binding", Value::Array(ob.into_iter().map(Value::Bytes).collect())));
            let claim = RoomSealed {
                claim: Some(BindingClaim { person: person.iss().to_owned(), occurrence: self.own_device_occurrence(person.iss()).await }),
                ..RoomSealed::default()
            }
            .encode()
            .map_err(|e| write_failed("binding claim", format!("{e:?}")))?;
            members.push(("sealed", Value::Bytes(claim)));
            // The invitation it answers: the node that reads the answer may be
            // another device of the inviter's, and seats nobody without it.
            // Left out where it would make the envelope too large; an inviter
            // before 0.7.7 reads its members by name and never looks at it.
            if let Some(st) = first_statement(&self.engine, &RowId(h32(&inv.proposal_row).map_err(store)?)).await? {
                let size: usize = members.iter().map(|(_, v)| cde::encode(v).len()).sum();
                if size + st.len() + 2_048 < ciris_edge::mesh::frame::MAX_SEALED_LEN {
                    members.push(("invitation", Value::Bytes(st)));
                }
            }
            voices
                .put_accepted(room, &inv.inviter, &inv.inviter_kem)
                .await
                .map_err(store)?;
            self.note(format!("room key {} offered for {room}; its acceptance waits for the inviter's proposal", w.iss()));
        } else if accept {
            let proposal = h32(&inv.proposal_row).map_err(store)?;
            let (w, vhead) = if inv.private {
                let existing = voices.get(room).await.map_err(store)?;
                let v = match existing {
                    Some(v) => v,
                    None => self.new_voice_for(person.iss(), Some(room), now_ms(), &[0; 32]).await?.0,
                };
                members.push((
                    "record",
                    Value::Bytes(hex::decode(&v.record_statement).map_err(store)?),
                ));
                (v.writer().await.map_err(store)?, Some(v.head().map_err(store)?))
            } else {
                (person.clone(), None)
            };
            let speaks = self.speaks_as(&w, vhead.as_ref()).await?;
            let d = pr::accept_invitation(
                &w.pen,
                GroupKind::Community,
                room,
                &proposal,
                None,
                &speaks.room_voice(),
                &self.own_records(&w).await?,
                now_ms(),
            )
            .map_err(|e| write_failed("accept_invitation", e))?;
            let (acc_row, acc) = self.sign_put(&w, &d, "membership:acceptance").await?;
            self.note(format!("acceptance {} of proposal {} signed by {}", row_hex(&acc_row), inv.proposal_row, w.iss()));
            members.push(("joiner", t(w.iss())));
            members.push(("acceptance", Value::Bytes(acc)));
            if let Some(pr_) = self.person_record(person.iss()).await? {
                members.push(("person_record", Value::Bytes(pr_)));
            }
            if inv.private {
                // Rev 10: the joiner's ROOM KEY owns this node in-room (the
                // row persist places the room's rows on this node by), and
                // the binding's first flow: the claim of the person behind it.
                let v = voices
                    .get(room)
                    .await
                    .map_err(store)?
                    .ok_or_else(|| store("the voice just minted is not held"))?;
                let ob = self.ensure_in_room_binding(&v).await?;
                members.push(("owner_binding", Value::Array(ob.into_iter().map(Value::Bytes).collect())));
                let claim = RoomSealed {
                    claim: Some(BindingClaim { person: person.iss().to_owned(), occurrence: self.own_device_occurrence(person.iss()).await }),
                    ..RoomSealed::default()
                }
                .encode()
                .map_err(|e| write_failed("binding claim", format!("{e:?}")))?;
                members.push(("sealed", Value::Bytes(claim)));
            } else {
                let ob = self.owner_binding_at(person, room).await?;
                members.push(("owner_binding", Value::Array(ob.into_iter().map(Value::Bytes).collect())));
            }
        } else {
            // This inviter is not shown again in this room (`invitation_is_held`).
            voices.put_declined_inviter(room, &inv.inviter).await.map_err(store)?;
            // A decline is a row (persist's `ask::produce::decline_invitation`,
            // `refs.answers` = the proposal), signed by the person the
            // proposal names, and carried to the inviter.
            let proposal = h32(&inv.proposal_row).map_err(store)?;
            let speaks = self.speaks_as(person, None).await?;
            let d = pr::decline_invitation(
                &person.pen,
                GroupKind::Community,
                room,
                &proposal,
                &speaks.room_voice(),
                now_ms(),
            )
            .map_err(|e| write_failed("decline_invitation", e))?;
            let (dec_row, dec) = self.sign_put(person, &d, "membership:decline").await?;
            self.note(format!("decline {} of proposal {} signed by {}", row_hex(&dec_row), inv.proposal_row, person.iss()));
            members.push(("decliner", t(person.iss())));
            members.push(("decline", Value::Bytes(dec)));
        }
        let id = self.send_to_each(&rcpts, &kem, &cde::encode(&map(members))).await?;
        // Accepting a two-person chat's invitation: this person's pair room
        // with the inviter IS this room (Client 12-05: the invitee read
        // is_pair_room false, and their own "open chat" founded a second
        // room). A pair room this person already keeps with them is left to
        // `settle_pair_races` (the lower room id wins on both sides).
        // The claim is proven first (0.7.7, `accepted_a_chat`).
        if accept {
            self.accepted_a_chat(person.iss(), &inv).await?;
        }
        voices.drop_invite(room).await.map_err(store)?;
        // Answered here: not listed again when another device passes it.
        voices.set_flag(&format!("inv_done/{room}")).await.map_err(store)?;
        // Which proposal: a later one is a new invitation (CIRISServer#1071).
        voices.put_answered_proposal(room, &inv.proposal_row).await.map_err(store)?;
        let _ = voices.kv.delete(format!("invite_pt/{room}").as_bytes()).await;
        self.answer_for(person.iss()).await?;
        Ok(id)
    }

    /// The person's own `key:record` statement, when held.
    async fn person_record(&self, person: &str) -> Result<Option<Vec<u8>>, Refusal> {
        let dir = self.engine.federation_directory();
        Ok(dir
            .edition2_statements_about("key:record", person)
            .await
            .map_err(store)?
            .into_iter()
            .next())
    }

    /// The person's owner binding of this node at the room's scope
    /// (`produce::owner_binding`, `BindingScope::Community(room)`), signed by
    /// the person, with the node's own voice over it (`further_voice`, the
    /// bound node's statement). Both statements are put here and carried.
    async fn owner_binding_at(&self, person: &Writer, room: &str) -> Result<Vec<Vec<u8>>, Refusal> {
        let node = self
            .engine
            .composite_signer("rooms owner binding")
            .map_err(|e| write_failed("owner_binding (node signer)", e))?;
        let key = ciris_persist::federation::edition2::produce::composite_public_key(node)
            .await
            .map_err(|e| write_failed("owner_binding (node key)", e))?;
        let kid = thumbprint(&key);
        let node_pen = Pen {
            kid,
            iss: identity_ref(&kid),
        };
        let scopes: Vec<String> = crate::auth::ownership::OWNER_BINDING_INFRA_SCOPES
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let d = pr::owner_binding(
            &person.pen,
            &node_pen.iss,
            &scopes,
            &ciris_persist::ask::produce::BindingScope::Community(room),
            now_ms(),
        )
        .map_err(|e| write_failed("owner_binding (room scope)", e))?;
        let (_, owner_st) = self.sign_put(person, &d, "owner_binding (room scope)").await?;
        let nd = pr::further_voice(&owner_st, &node_pen)
            .map_err(|e| write_failed("owner_binding node voice", e))?;
        let sig = node
            .sign_composite(&nd.sig_structure)
            .await
            .map_err(|e| write_failed("owner_binding node voice", e))?;
        let node_st = nd.assemble(sig);
        self.put(&node_st, "owner_binding node voice (room scope)").await?;
        Ok(vec![owner_st, node_st])
    }

    /// The inviter's side of an answer: put the carried rows through the
    /// door, check the acceptance against the proposal this node made, then
    /// admit the joiner by a counted widening CITING THE ACCEPTANCE and grant
    /// the current key.
    async fn on_answer(&self, person: &Writer, v: &Value) -> Result<(), Refusal> {
        if !matches!(v.get_text("accept"), Some(Value::Bool(true))) {
            // A decline: keep the carried `membership:decline:v1` row.
            if let Some(dec) = bytes_of(v, "decline") {
                let row = self.admit_carried(&dec, "the invitee's membership:decline").await;
                self.note(format!(
                    "decline {} by {} held for room {}",
                    row.as_ref().map(row_hex).unwrap_or_default(),
                    text_of(v, "decliner").unwrap_or_default(),
                    text_of(v, "room").unwrap_or_default()
                ));
            }
            return Ok(());
        }
        let room_id = text_of(v, "room").unwrap_or_default();
        let joiner = text_of(v, "joiner").unwrap_or_default();
        let Some(room) = self.view(&room_id).await? else {
            return Err(Refusal::new(404, "community.not_found", room_id));
        };
        pass_steps::mark("answer:view");
        let acceptance = bytes_of(v, "acceptance").unwrap_or_default();
        if acceptance.is_empty() && room.private && matches!(v.get_text("keyed"), Some(Value::Bool(true))) {
            return Box::pin(self.on_key_offer(person, &room, &joiner, v)).await;
        }
        if acceptance.is_empty() {
            return Err(Refusal::new(
                409,
                "membership.answer_carries_no_acceptance",
                format!("an answer for {room_id} carries no membership:acceptance row; nobody is seated without one"),
            ));
        }
        self.admit_carried(&bytes_of(v, "person_record").unwrap_or_default(), "the joiner's person record").await;
        if let Some(Value::Array(ob)) = v.get_text("owner_binding") {
            for st in ob.iter().filter_map(Value::as_bytes) {
                self.admit_carried(st, "the joiner's owner binding (room scope)").await;
                self.note_in_room_binding(st);
            }
        }
        if let Some(sealed) = bytes_of(v, "sealed") {
            match RoomSealed::decode(&sealed) {
                Ok(rs) => {
                    if let Some(c) = rs.claim {
                        self.bindings.claim(&room_id, &joiner, &c.person);
                        for st in &c.occurrence {
                            self.admit_carried(st, "the joiner's claimed occurrence").await;
                        }
                        self.note_claimed_device(&room_id, &joiner, &c.occurrence);
                        self.note(format!("binding claim heard: {joiner} in {room_id} claims {}", c.person));
                    }
                }
                Err(e) => self.note(format!("an answer's binding flows did not decode: {e:?}")),
            }
        }
        self.admit_carried(&bytes_of(v, "record").unwrap_or_default(), "the joiner's room-key record").await;
        self.admit_carried(&acceptance, "the joiner's acceptance").await;
        pass_steps::mark("answer:admit");
        // The admission conditions (CC): the acceptance by K answers a
        // proposal for the same room, and is held before its expires_at.
        let acc = rows::decode_statement(&acceptance)
            .map_err(|e| Refusal::new(400, "membership.acceptance_malformed", e.to_owned()))?;
        let signer = acc.author.clone().unwrap_or_else(|| acc.iss.clone());
        if signer != joiner || acc.iss != joiner {
            return Err(Refusal::new(
                409,
                "membership.acceptance_not_by_joiner",
                format!("the acceptance is signed by {} for {signer}, the answer names {joiner}", acc.iss),
            ));
        }
        if text_of(&acc.payload, "group").as_deref() != Some(room.group.as_str()) {
            return Err(Refusal::new(409, "membership.acceptance_other_room", room.group.clone()));
        }
        let answered = ref_of(&acc.payload, "answers")
            .ok_or_else(|| Refusal::new(409, "membership.acceptance_answers_nothing", row_hex(&acc.row_id)))?;
        let proposed = self
            .voices()
            .await?
            .proposal(&row_hex(&answered))
            .await
            .map_err(store)?
            .filter(|p| p.room == room.group)
            .ok_or_else(|| {
                Refusal::new(
                    409,
                    "membership.acceptance_answers_no_proposal_of_ours",
                    format!("{} is no proposal this node made for {}", row_hex(&answered), room.group),
                )
            })?;
        // CC 3.1.3.2 (kernel 0.6): the proposal names exactly the key whose
        // acceptance seats it.
        if proposed.invitee != joiner {
            return Err(Refusal::new(
                409,
                "membership.acceptance_not_by_joiner",
                format!("proposal {} names {}, the acceptance is by {joiner}", row_hex(&answered), proposed.invitee),
            ));
        }
        let held_at = now_ms();
        if held_at > proposed.expires_at_ms {
            return Err(Refusal::new(
                409,
                "membership.proposal_expired",
                format!("proposal {} expired at {} ms; the acceptance was held at {held_at} ms", row_hex(&answered), proposed.expires_at_ms),
            ));
        }
        // CC 3.1.3.2 (kernel 0.6): the acceptance answers the proposal before
        // its `expires_at`, and the widening's own `asserted_at` precedes it.
        if acc.asserted_at_ms >= proposed.expires_at_ms {
            return Err(Refusal::new(
                409,
                "membership.proposal_expired",
                format!("the acceptance {} is asserted at or after the proposal's expiry", row_hex(&acc.row_id)),
            ));
        }
        // The same acceptance again seats nobody (`let_in`).
        self.is_first_acceptance(&room, &joiner, &answered).await?;
        pass_steps::mark("answer:first_acceptance");
        // Blocked since they were invited: not seated, and told nothing.
        self.let_in_unless_blocked(&room.group, &joiner, None).await?;
        if room.private {
            // What let their key be proposed still holds.
            self.still_let_in(&room, &joiner).await?;
        }
        pass_steps::mark("answer:let_in");
        let (w, voice) = self.writer_in(&room, person).await?;
        pass_steps::mark("answer:writer_in");
        let (head, further_heads) = self.heads(&room.group).await?;
        pass_steps::mark("answer:head");
        let at = now_ms();
        if at >= proposed.expires_at_ms {
            return Err(Refusal::new(
                409,
                "membership.proposal_expired",
                format!("proposal {} expired at {} ms before the widening ({at} ms)", row_hex(&answered), proposed.expires_at_ms),
            ));
        }
        let vhead = voice.as_ref().map(Voice::head).transpose().map_err(store)?;
        let speaks = self.speaks_as(&w, vhead.as_ref()).await?;
        pass_steps::mark("answer:speaks_as");
        // Persist names every resignation of the room here too (CC 3.1.3.2,
        // CIRISServer#1071), in every room kind.
        let cites = self.counted_cites(&room, &all_heads(&head, &further_heads)).await?;
        pass_steps::mark("answer:cites");
        let change = Change {
            kind: GroupKind::Community,
            group: &room.group,
            member: &joiner,
            head: &head,
            further_heads: &further_heads,
            effective_at_ms: at,
            asserted_at_ms: at,
            voice: speaks.room_voice(),
            voice_entries: voice_entries(&cites),
        };
        let d = pr::counted_widening(&w.pen, &change, &acc.row_id.0, None, at)
            .map_err(|e| write_failed("counted_widening", e))?;
        let (wrow, wst) = self.sign_put(&w, &d, "counted_widening").await?;
        pass_steps::mark("answer:sign_put");
        self.was_let_in(&room.group, &joiner, &answered).await;
        // Rev 14: the other members' nodes present the room only once they
        // hold every row the widening names, and the joiner's room-key
        // record and the proposal of it (both with the joiner as `sub`) are
        // not replicated to them while the joiner is unseated. Carry them,
        // with the acceptance and the widening, to every other seated key.
        if room.private {
            let mut carried = vec![bytes_of(v, "record").unwrap_or_default()];
            if let Some(p) = first_statement(&self.engine, &answered).await? {
                carried.push(p);
            }
            carried.push(acceptance.clone());
            carried.push(wst.clone());
            let others: Vec<String> = room.roster.iter().filter(|k| **k != w.iss() && **k != joiner).cloned().collect();
            self.carry_to(&room.group, &others, &carried).await;
            // And the joiner: the key records of the seated members other
            // than this voice (the invitation carried this voice's), so the
            // joiner's node can verify a further voice that seats it.
            let dir = self.engine.federation_directory();
            let mut records = Vec::new();
            for k in &others {
                if let Ok(held) = dir.edition2_statements_about("key:record", k).await {
                    records.extend(held);
                }
            }
            // And the row that seats it, last, for it rests on those. It came
            // to the joiner only by the exchange with a member's node, and on a
            // link that kept failing between two networks that took two minutes
            // (2026-12-27): the joiner had said yes and could not call.
            records.push(wst);
            self.carry_to(&room.group, std::slice::from_ref(&joiner), &records).await;
            self.brings_in(&room.group, &joiner, &wrow).await;
        }
        pass_steps::mark("answer:carry");
        self.note(format!(
            "widening {} of {joiner} in {} put (cites acceptance {} of proposal {})",
            row_hex(&wrow),
            room.group,
            row_hex(&acc.row_id),
            row_hex(&answered)
        ));
        if let Some(voice) = voice {
            self.grant_current_to(&room, &w, &voice, &joiner).await?;
            pass_steps::mark("answer:grant");
            self.advance_bindings(person).await;
            pass_steps::mark("bindings");
        }
        Ok(())
    }

    /// Admission: grant this voice's CURRENT key to `joiner` (no new epoch);
    /// mint first if this voice has none.
    async fn grant_current_to(&self, room: &RoomView, w: &Writer, voice: &Voice, joiner: &str) -> Result<(), Refusal> {
        let rid = RoomId(room.group.clone());
        let minter = self.writes_as(&room.group, w).await;
        let cur = {
            let g = self.keys().await?;
            g.k().ensure_loaded(&rid).await.map_err(keys_err)?;
            g.k().current_key(&rid, &minter)
        };
        match cur {
            Some((name, handle)) => {
                let room = self.view(&room.group).await?.unwrap_or_else(|| room.clone());
                // Every key the current mint has not reached, the joiner's
                // once its seat concludes (the admission sweep reaches it
                // when it concludes later).
                let _ = joiner;
                self.grant_held(&room, w, voice, &[(name, handle)]).await?;
            }
            None => {
                self.ensure_mint(room, w, voice).await?;
            }
        }
        Ok(())
    }

    // ─── A further voice on a pending roster change (rev 14) ────────────────

    /// The room's pending widenings and removals (persist `seats::pending_of`)
    /// as `person` sees them: who they seat or remove, the voices held, and
    /// whether this person's key in the room may still add its voice.
    ///
    /// # Errors
    /// `community.not_found` when `person` holds no seated key in the room;
    /// the seat lane's refusal.
    pub async fn pending(&self, room: &RoomView, person: &Writer) -> Result<Vec<PendingChange>, Refusal> {
        let (w, _) = self.writer_in(room, person).await?;
        let me = w.iss().to_owned();
        let mut out = Vec::new();
        for p in self.pending_rows(&room.group).await? {
            let member = self.change_member(&p.row).await?;
            let voiced = p.voices.iter().any(|k| *k == me);
            out.push(PendingChange {
                row: row_hex(&p.row),
                may_voice: !voiced && member.as_deref() != Some(me.as_str()),
                leaf: p.leaf,
                member,
                voices: p.voices,
                voiced,
            });
        }
        Ok(out)
    }

    async fn pending_rows(&self, group: &str) -> Result<Vec<seats::Pending>, Refusal> {
        let gid = seats::group_id32(group).ok_or_else(|| not_a_member(group))?;
        let dir = self.engine.federation_directory();
        seats::pending_of(dir.as_ref(), &gid).await.map_err(|e| {
            said(503, "community.undecided", "The room has no member list yet.", format!("persist seats::pending_of({group}): {e}"))
        })
    }

    /// The `member` a widening or removal names (from its held statement).
    async fn change_member(&self, row: &RowId) -> Result<Option<String>, Refusal> {
        let Some(st) = first_statement(&self.engine, row).await? else {
            return Ok(None);
        };
        Ok(rows::decode_statement(&st).ok().and_then(|r| text_of(&r.payload, "member")))
    }

    /// Add this person's voice (their room key in a private room, their own
    /// key in a public one) to the pending widening or removal `row`:
    /// persist's `ask::produce::further_voice` over a held statement of the
    /// row (same payload, so the same row id), signed and put through the
    /// door. When the change concludes on this voice: a widening grants this
    /// voice's current key to the joiner (the seat follows as on the
    /// inviter's node); a removal closes every key held for the room
    /// ([`Self::close_for_removal`]) so the next write mints an epoch the
    /// removed key is not granted.
    ///
    /// # Errors
    /// 404 `community.not_found` (no seated key here), 409
    /// `community.not_pending` (no such pending change in this room), 409
    /// `community.already_voiced`, 409 `community.subject_may_not_voice` (the
    /// key a removal removes is no voice on it).
    pub async fn voice_pending(&self, room: &RoomView, person: &Writer, row: &RowId) -> Result<Voiced, Refusal> {
        let (w, voice) = self.writer_in(room, person).await?;
        let Some(p) = self.pending_rows(&room.group).await?.into_iter().find(|p| p.row == *row) else {
            return Err(said(
                409,
                "community.not_pending",
                "That change is not waiting on anyone.",
                format!("{} is no pending widening or removal of {}", row_hex(row), room.group),
            ));
        };
        if p.voices.iter().any(|k| k == w.iss()) {
            return Err(said(
                409,
                "community.already_voiced",
                "You have already signed this change.",
                format!("{} already holds the voice of {}", row_hex(row), w.iss()),
            ));
        }
        let member = self.change_member(row).await?;
        if member.as_deref() == Some(w.iss()) {
            return Err(said(
                409,
                "community.subject_may_not_voice",
                "You can't sign a change about yourself.",
                format!("{} names {} as its member", row_hex(row), w.iss()),
            ));
        }
        let st = first_statement(&self.engine, row)
            .await?
            .ok_or_else(|| write_failed("further_voice", "no statement of the row is held"))?;
        let d = pr::further_voice(&st, &w.pen).map_err(|e| write_failed("further_voice", e))?;
        let (id, mine) = self.sign_put(&w, &d, "further_voice").await?;
        if id != *row {
            return Err(write_failed("further_voice", format!("the voice names {}, not {}", row_hex(&id), row_hex(row))));
        }
        let still = self.pending_rows(&room.group).await?.into_iter().find(|q| q.row == *row);
        let concluded = still.is_none();
        // Carry this voice to the other seated keys (replication does not carry
        // a row whose `sub` is an unseated key; rev 14). Every other voice came
        // to them from whoever gave it, so only the one that decides brings them
        // all, for whoever missed one: with each bringing all before it, a room
        // of n sent n³ statements for one new member (#1121). The key the row
        // names has none of them, and is brought all there are.
        if room.private {
            let seated: Vec<String> = room.roster.iter().filter(|k| **k != w.iss() && Some(*k) != member.as_ref()).cloned().collect();
            // This voice's own key record first: a node that never held it
            // (the joiner's) cannot verify the voice without it.
            let record = voice.as_ref().and_then(|v| hex::decode(&v.record_statement).ok());
            let mut all: Vec<Vec<u8>> = record.iter().cloned().collect();
            all.extend(self.voices_of_row(row).await?);
            if concluded {
                self.carry_to(&room.group, &seated, &all).await;
            } else {
                let this: Vec<Vec<u8>> = record.into_iter().chain([mine]).collect();
                self.carry_to(&room.group, &seated, &this).await;
            }
            if let Some(m) = member.as_ref().filter(|m| **m != w.iss()) {
                self.carry_to(&room.group, std::slice::from_ref(m), &all).await;
            }
        }
        self.note(format!(
            "further voice of {} on {} {} in {} put; {}",
            w.iss(),
            p.leaf,
            row_hex(row),
            room.group,
            if concluded { "concluded".to_owned() } else { format!("still pending: {still:?}") }
        ));
        if concluded {
            let now = self.view(&room.group).await?.unwrap_or_else(|| room.clone());
            match (p.leaf.as_str(), &voice, &member) {
                ("widening", Some(v), Some(joiner)) if now.roster.contains(joiner) => {
                    self.grant_current_to(&now, &w, v, joiner).await?;
                }
                ("removal", Some(_), Some(gone)) if !now.roster.contains(gone) => {
                    self.close_for_removal(&room.group, row).await?;
                }
                _ => {}
            }
        }
        Ok(Voiced {
            row: row_hex(row),
            leaf: p.leaf,
            concluded,
            voices: still.map_or_else(Vec::new, |q| q.voices),
        })
    }

    /// Every held statement (voice) of `row`.
    async fn voices_of_row(&self, row: &RowId) -> Result<Vec<Vec<u8>>, Refusal> {
        let dir = self.engine.federation_directory();
        dir.edition2_voices(row).await.map_err(store)
    }

    /// Send `rows` to each room key in `keys` as a sealed `rows` envelope
    /// (the receiver puts each through its door, [`Self::admit_carried`]).
    /// Best effort: a key with no held record, or a send edge refuses, is
    /// noted and skipped.
    async fn carry_to(&self, room: &str, keys: &[String], rows_: &[Vec<u8>]) {
        let rows_: Vec<Vec<u8>> = rows_.iter().filter(|r| !r.is_empty()).cloned().collect();
        if rows_.is_empty() {
            return;
        }
        // Diagnostic switch (rev 14, E1/E2): `CIRIS_TEST_NO_CARRY=1` turns the
        // carry off, so a test sees what replication alone moves. The carry
        // is ON by default.
        if std::env::var("CIRIS_TEST_NO_CARRY").is_ok_and(|v| v == "1") {
            self.note(format!("carry: off (CIRIS_TEST_NO_CARRY=1); {} rows not carried to {} keys in {room}", rows_.len(), keys.len()));
            return;
        }
        for k in keys {
            // A joiner's key not seated yet is reached by its node too
            // (CIRISServer#1073).
            let rcpts = self.rcpts_for_key(room, k).await;
            let kem = self.kem_of(k).await.ok().flatten();
            let (false, Some(kem)) = (rcpts.is_empty(), kem) else {
                self.note(format!("carry: no record held for {k}; {} rows not carried", rows_.len()));
                continue;
            };
            for rcpt in rcpts {
                match self.send_rows(room, rcpt, &kem, &rows_).await {
                    Ok(()) => self.note(format!("carry: {} rows to {k} in {room}", rows_.len())),
                    Err(e) => self.note(format!("carry: rows to {k} in {room} not sent: {e}")),
                }
            }
        }
    }

    /// Close every key held for a private room after the concluded removal
    /// `row`, once per removal (a marker in the sealed store, so the hook and
    /// the verb that concluded it never close twice, and a restart re-reads
    /// nothing as new).
    async fn close_for_removal(&self, group: &str, row: &RowId) -> Result<bool, Refusal> {
        let voices = self.voices().await?;
        let key = row_hex(row);
        if voices.removal_closed(&key).await.map_err(store)? {
            return Ok(false);
        }
        self.note_removal(group).await?;
        voices.mark_removal_closed(&key).await.map_err(store)?;
        self.note(format!("removal {key} concluded in {group}: every key held for the room is closed; the next write mints"));
        Ok(true)
    }

    // ─── The admitted-row hook (rev 14) ─────────────────────────────────────

    /// THE hook for "rows were admitted to this node's store", whatever path
    /// they came by (replication, an own put, a carried row). Today it is fed
    /// by [`Self::admitted_pass`] (persist's statements-since cursor, read by
    /// the mail pass); an edge admission event can call it directly.
    ///
    /// 0.6 rev 15: it filters on each item's FAMILY (persist 62.0.2
    /// `FeedItem.family`, the row header's family id) and acts per row:
    /// - a key grant (`key_grant:epoch:v1`'s family) installs the held epoch
    ///   grants of the room the grant names;
    /// - a `membership:.stage` row whose dimension is a removal
    ///   (`membership:removal:v1`) or a resignation
    ///   (`membership:resignation:v1`) closes the room's keys once that row
    ///   has concluded (out of `pending_of`, its member off the roster). A
    ///   resignation concluded on another node closes keys here too (rev 14
    ///   S1).
    ///
    /// - any other such row may be the yes that lets a newcomer in: the one who let
    ///   them in tells them ([`brought_in`]).
    ///
    /// - a file's withdrawal wakes the file receipts
    ///   ([`Self::sign_owed_receipts`]).
    ///
    /// Every other item is ignored. The family alone does not tell a removal
    /// from another stage (every stage is `membership:.stage`), so the row's
    /// dimension is read from its held statement.
    pub async fn on_admitted(&self, items: &[ciris_persist::ask::reads::FeedItem]) -> Result<(), Refusal> {
        let grant_family = family_of_dimension(KEY_GRANT_DIMENSION);
        let stage_family = family_of_dimension(REMOVAL_DIMENSION);
        let mut grant_rooms: BTreeSet<String> = std::mem::take(
            &mut *self.grants_waiting.lock().unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        let mut ends: Vec<(RowId, String, String)> = Vec::new();
        let mut somebody_moves = false;
        let mut came = Vec::new();
        if items.iter().any(|it| it.family.starts_with("ownership:") || it.family == "identity:occurrence_revocation" || to_sign::may_ask(&it.family)) {
            self.tell_asked();
        }
        let chat_family = family_of_dimension(CHAT_DIMENSION);
        let file_family = family_of_dimension(FILE_DIMENSION);
        for it in items {
            let grant = grant_family.as_deref() == Some(it.family.as_str());
            let stage = stage_family.as_deref() == Some(it.family.as_str());
            let chat = chat_family.as_deref() == Some(it.family.as_str());
            let file = file_family.as_deref() == Some(it.family.as_str());
            if !grant && !stage && !chat && !file {
                continue;
            }
            let Some(st) = first_statement(&self.engine, &it.row).await? else { continue };
            let Ok(r) = rows::decode_statement(&st) else { continue };
            if (file || chat) && ciris_persist::federation::erasable::is_erasable(&r.payload) {
                self.text_is_owed(&it.row, r.asserted_at_ms);
            }
            if file || chat {
                came.extend(notify::Came::read(it.row, r.clone()));
            }
            if file {
                if matches!(r.row_type.as_str(), "withdraws" | "recants") {
                    self.file_withdrawn.notify_one();
                }
                continue;
            }
            if chat {
                // One line per content row admitted here (CIRISServer#961),
                // this node's own included: `lag_ms` is the time from the
                // author's signed instant to this node holding the row.
                let body = r.payload.get_text("body");
                // Read outside the macro: tracing brings its own `Value` into
                // scope for field expressions.
                let epoch = body.and_then(|b| b.get_text("epoch")).and_then(Value::as_u64);
                tracing::info!(
                    room = %text_of(&r.payload, "community_id").unwrap_or_default(),
                    row = %row_hex(&it.row),
                    dimension = %text_of(&r.payload, ciris_persist::federation::envelope::paths::DIMENSION).unwrap_or_default(),
                    row_type = %r.row_type,
                    author = %r.author.clone().unwrap_or_default(),
                    asserted_at_ms = r.asserted_at_ms,
                    lag_ms = now_ms().saturating_sub(r.asserted_at_ms),
                    epoch = ?epoch,
                    minter = %body.and_then(|b| text_of(b, "minter")).unwrap_or_default(),
                    "rooms: content row admitted"
                );
                if text_of(&r.payload, ciris_persist::federation::envelope::paths::DIMENSION).as_deref() == Some(NAME_DIMENSION) {
                    if let Some(g) = text_of(&r.payload, "community_id") {
                        self.names_seen_in(&g);
                    }
                }
                continue;
            }
            if grant {
                if let Some(g) = text_of(&r.payload, "community") {
                    grant_rooms.insert(g);
                }
            } else if let Some(end) = membership_end(&r) {
                if !ends.iter().any(|(row, ..)| *row == it.row) {
                    ends.push((it.row, end.0, end.1));
                }
            } else {
                somebody_moves = true;
            }
        }
        if somebody_moves {
            self.bring_decisions().await;
            self.seats_waited_for().await;
        }
        self.no_longer_waiting(&came).await;
        self.tell_messages(came).await;
        if grant_rooms.is_empty() && ends.is_empty() {
            return Ok(());
        }
        let all = self.voices().await?.all().await.map_err(store)?;
        for v in all {
            let grants_here = grant_rooms.contains(&v.group);
            let ends_here: Vec<_> = ends.iter().filter(|(_, g, _)| *g == v.group).cloned().collect();
            if !grants_here && ends_here.is_empty() {
                continue;
            }
            let room = match self.view(&v.group).await {
                Ok(Some(room)) => room,
                _ => {
                    // The seat lane cannot present the room yet: a grant waits
                    // for the next pass; a removal is caught by the start-up sweep
                    // or the next voice on it.
                    if grants_here {
                        self.grants_waiting
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .insert(v.group.clone());
                    }
                    continue;
                }
            };
            if !room.private {
                continue;
            }
            if grants_here {
                if let Err(e) = self.install_grants(&room, &v).await {
                    tracing::debug!(refusal = %e, room = %room.group, "rooms: grants not installed on admission");
                }
                // 0.7.8: a name row that waited for a key of this room may
                // open now. Until 0.7.8 its room was read on 12 passes and
                // then never again.
                self.names_owed().key_installed(&room.group);
            }
            if !ends_here.is_empty() {
                // The person's own leave, signed on another of their devices
                // (CIRISServer#1071): this device follows it.
                self.follow_leave_elsewhere(&v, &ends_here).await;
                self.close_ended(&room, &v, &ends_here).await?;
            }
        }
        Ok(())
    }

    /// Close the room's keys for each concluded removal or resignation in
    /// `ends` not yet acted on: the row is out of `pending_of` and its member
    /// off the roster, and this node's voice is still seated.
    async fn close_ended(&self, room: &RoomView, v: &Voice, ends: &[(RowId, String, String)]) -> Result<(), Refusal> {
        let me = v.writer().await.map_err(store)?.pen.iss;
        if !room.roster.contains(&me) {
            return Ok(());
        }
        let pending: BTreeSet<RowId> = self
            .pending_rows(&room.group)
            .await
            .map(|l| l.into_iter().map(|p| p.row).collect())
            .unwrap_or_default();
        for (row, group, member) in ends {
            if *group != room.group || pending.contains(row) || room.roster.contains(member) {
                continue;
            }
            if let Err(e) = self.close_for_removal(&room.group, row).await {
                self.note(format!("{} concluded in {}, the keys did not close: {e}", row_hex(row), room.group));
            }
            // A member who left or was removed is out of the room's live
            // call here too (CIRISServer#1071).
            self.calls().roster_may_have_changed(&room.group).await;
        }
        Ok(())
    }

    /// The start-up sweep (the first pass after a start): for every private
    /// room this node holds a voice in, install the held grants and close the
    /// keys for every concluded removal or resignation not yet acted on.
    /// [`Self::reach_room`] over every private room this node holds a voice in.
    /// Answers whether a whole look is owed in one of them.
    async fn reach_all(&self) -> bool {
        let Ok(voices) = self.voices().await else { return false };
        let Ok(all) = voices.all().await else { return false };
        let mut owed = false;
        for v in all {
            let Ok(Some(room)) = self.view(&v.group).await else { continue };
            if !room.private {
                continue;
            }
            match self.reach_room(&room, &v).await {
                Ok(later) => owed |= later,
                Err(e) => tracing::debug!(refusal = %e, room = %room.group, "rooms: mints not reached"),
            }
        }
        owed
    }

    async fn membership_admitted(&self) -> Result<(), Refusal> {
        let all = self.voices().await?.all().await.map_err(store)?;
        if all.is_empty() {
            return Ok(());
        }
        let ends = self.held_ends().await?;
        for v in all {
            // One room the seat lane cannot decide yet (a row it names not
            // held) never stops the others.
            let Ok(Some(room)) = self.view(&v.group).await else { continue };
            if !room.private {
                continue;
            }
            if let Err(e) = self.install_grants(&room, &v).await {
                tracing::debug!(refusal = %e, room = %room.group, "rooms: grants not installed on admission");
            }
            if let Err(e) = self.reach_room(&room, &v).await {
                tracing::debug!(refusal = %e, room = %room.group, "rooms: mints not reached on admission");
            }
            // At start: a leave signed on another device while this one was
            // off (CIRISServer#1071).
            self.follow_leave_elsewhere(&v, &ends).await;
            self.close_ended(&room, &v, &ends).await?;
        }
        Ok(())
    }

    /// Every held removal and resignation row: (row, room, member).
    async fn held_ends(&self) -> Result<Vec<(RowId, String, String)>, Refusal> {
        let Some(fam) = family_of_dimension(REMOVAL_DIMENSION) else {
            return Ok(Vec::new());
        };
        let dir = self.engine.federation_directory();
        let mut out = Vec::new();
        for id in rows::rows_by_family(dir.as_ref(), &fam).await.map_err(store)? {
            let Some(st) = first_statement(&self.engine, &id).await? else { continue };
            let Ok(r) = rows::decode_statement(&st) else { continue };
            if let Some((g, m)) = membership_end(&r) {
                out.push((id, g, m));
            }
        }
        Ok(out)
    }

    /// Read persist's admitted statements after this node's saved cursor
    /// (`FederationDirectory::edition2_statements_since`, this node's
    /// admission order), name each (`ask::reads::feed_item`), feed them to
    /// [`Self::on_admitted`], then save the cursor. The first pass after a
    /// start also runs the membership step once, whatever it read.
    ///
    /// # Errors
    /// The store's refusal.
    pub async fn admitted_pass(&self) -> Result<usize, Refusal> {
        const PAGE: u32 = 500;
        const MAX_PAGES: usize = 20;
        let voices = self.voices().await?;
        let mut cursor = voices.admitted_cursor().await.map_err(store)?;
        // Without a kept place the feed is the whole store from its beginning, and
        // nothing in that is news.
        let had_place = cursor.is_some();
        let dir = self.engine.federation_directory();
        let mut items = Vec::new();
        let mut arrived = strangers::Arrived::Nothing;
        let mut names: Option<BTreeSet<String>> = None;
        for _ in 0..MAX_PAGES {
            let page = dir.edition2_statements_since(cursor.as_ref(), PAGE).await.map_err(store)?;
            let Some(last) = page.last() else { break };
            cursor = Some(last.cursor);
            let full = page.len() >= PAGE as usize;
            if names.is_none() {
                names = Some(self.room_names().await);
            }
            if let Some(names) = &names {
                let came = strangers::arrived(page.iter().map(|s| &s.bytes[..]), names, strangers::Grants::ChangeNothing);
                arrived = arrived.max(came);
            }
            // 0.7.8: a room whose names could not be read is read again when
            // a row lands that names what it waits for (a member's in-room
            // binding, the owner of a member's node, a seat). Until 0.7.8
            // such a room was read on 12 passes and then never again.
            // The first reading of the feed after a start goes over rows that
            // were here already: `names_owed_at_start` looks at those rooms.
            let new = self.admitted_primed.load(std::sync::atomic::Ordering::SeqCst);
            self.names_rows_landed(page.iter().map(|s| &s.bytes[..]), names.as_ref().filter(|_| new));
            items.extend(page.iter().filter_map(|s| ciris_persist::ask::reads::feed_item(&s.bytes).ok()));
            if !full {
                break;
            }
        }
        let first = !self.admitted_primed.swap(true, std::sync::atomic::Ordering::SeqCst);
        if first {
            self.membership_admitted().await?;
        }
        // The first pass too: what came in between the last pass before the stop and
        // this one (a phone that a push started has its message before this pass runs)
        // was read past until 2027-01-01, and went on being shown as waited for.
        pass_steps::mark("admitted");
        if !first || had_place {
            self.on_admitted(&items).await?;
            pass_steps::mark("admitted:acted_on");
        }
        if !first {
            // A seating, a later device's key or a roster change can arrive
            // under several families; any row that is not room content may
            // leave a mint unreached. A stranger's introduction is looked at
            // later (`strangers`).
            let look = strangers::look(
                arrived,
                &mut self.reach_owed.lock().unwrap_or_else(std::sync::PoisonError::into_inner),
                std::time::Instant::now(),
            );
            if look {
                if self.reach_all().await {
                    self.reach_owed.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get_or_insert_with(std::time::Instant::now);
                }
                pass_steps::mark("admitted:reach");
            }
        }
        if let Some(c) = cursor {
            voices.put_admitted_cursor(&c).await.map_err(store)?;
        }
        Ok(items.len())
    }

    /// The inviter's side of a private room's key offer: the joiner's room
    /// key, its record, its in-room owner binding and its binding claim are
    /// put through the door; the record must name this room and be the
    /// joiner's own; then this node's voice proposes THAT key
    /// (`propose_member` naming it, CC 3.1.3.2) and sends the proposal to it,
    /// sealed to its `kem_xwing_pubkey`.
    async fn on_key_offer(&self, person: &Writer, room: &RoomView, joiner: &str, v: &Value) -> Result<(), Refusal> {
        let mut claimed_person: Option<String> = None;
        let room_id = room.group.clone();
        if room.roster.iter().any(|k| k == joiner) {
            self.note(format!("the room key {joiner} is in {room_id} already; its answer changes nothing"));
            return Ok(());
        }
        // The invitation it answers (a joiner from 0.7.7 brings it): a row of
        // the room, signed by who invited them.
        self.admit_carried(&bytes_of(v, "invitation").unwrap_or_default(), "the invitation the joiner answers").await;
        self.admit_carried(&bytes_of(v, "person_record").unwrap_or_default(), "the joiner's person record").await;
        let record = bytes_of(v, "record").unwrap_or_default();
        self.admit_carried(&record, "the joiner's room-key record").await;
        let rec = rows::decode_statement(&record)
            .map_err(|e| said(400, "membership.acceptance_mismatch", "That answer doesn't match the invitation it names.", format!("the offered room key's record: {e}")))?;
        if rec.iss != joiner || text_of(&rec.payload, "room").as_deref() != Some(room_id.as_str()) {
            return Err(said(
                409,
                "membership.acceptance_mismatch", "That answer doesn't match the invitation it names.",
                format!("the offered key {joiner} has a record by {} naming room {:?}", rec.iss, text_of(&rec.payload, "room")),
            ));
        }
        if let Some(Value::Array(ob)) = v.get_text("owner_binding") {
            for st in ob.iter().filter_map(Value::as_bytes) {
                self.admit_carried(st, "the joiner's owner binding (room scope)").await;
                self.note_in_room_binding(st);
            }
        }
        if let Some(sealed) = bytes_of(v, "sealed") {
            match RoomSealed::decode(&sealed) {
                Ok(rs) => {
                    if let Some(c) = rs.claim {
                        for st in &c.occurrence {
                            self.admit_carried(st, "the joiner's claimed occurrence").await;
                        }
                        self.note_claimed_device(&room_id, &joiner, &c.occurrence);
                        self.note(format!("binding claim heard: {joiner} in {room_id} claims {}", c.person));
                        claimed_person = Some(c.person.clone());
                    }
                }
                Err(e) => self.note(format!("an answer's binding flows did not decode: {e:?}")),
            }
        }
        // Blocked since they were invited: their key is not proposed, and
        // they are told nothing.
        pass_steps::mark("offer:admit");
        self.let_in_unless_blocked(&room_id, joiner, Some(v)).await?;
        pass_steps::mark("offer:blocked");
        // A yes alone lets nobody in (`let_in`): a member's further key, or an
        // invitation that stands; and the key is proven to be that person's.
        self.let_in_or_keep(room, joiner, v).await?;
        pass_steps::mark("offer:let_in");
        let (w, voice) = self.writer_in(room, person).await?;
        let Some(voice) = voice else {
            return Err(said(409, "community.private_room", "This is a private room. You join it when a member invites you and you accept.", "a private room's proposal is made by a room key"));
        };
        let kem = self
            .kem_of(joiner)
            .await?
            .ok_or_else(|| Refusal::new(409, "membership.invitee_has_no_binding_key", format!("no kem_xwing_pubkey held for {joiner}")))?;
        // Addressed to the joiner's NODE, sealed to its room key
        // (CIRISServer#1073): the room key is not seated until the widening
        // this proposal starts counts, and the mailbox routes mail for a room
        // key only to a node it places in the key's room (edge `mail_claim`),
        // so the proposal addressed to the key waited for ever. The node is
        // the one the joiner's in-room owner binding (carried in its answer,
        // noted above) names. The key's own address follows, as 0.7.6 sent
        // it ([`Self::rcpts_for_key`]).
        pass_steps::mark("offer:writer_in");
        let rcpts = self.rcpts_for_key(&room_id, joiner).await;
        pass_steps::mark("offer:rcpts");
        let node_rcpt = self.bindings.noted_node(&room_id, joiner).as_deref().and_then(identity_ref_thumbprint);
        if rcpts.is_empty() {
            return Err(said(400, "membership.invitee_malformed", "That person's identity couldn't be read.", joiner));
        }
        // A yes that comes twice is one answer (`held`): one proposal.
        let (prow, pt) = match self.proposed_before(&room_id, joiner).await {
            held::ProposedBefore::JustNow => {
                self.note(format!("a second copy of the yes of {joiner} in {room_id}: its key was proposed a moment ago"));
                return Ok(());
            }
            held::ProposedBefore::Again(row, text) => (row, text),
            held::ProposedBefore::No => {
                let (proposal, prow) = self.propose(room, &w, Some(&voice), joiner).await?;
                let text = cde::encode(&map(vec![
                    ("t", t("propose")),
                    ("room", t(&room_id)),
                    ("proposal", Value::Bytes(proposal)),
                    ("inviter", t(w.iss())),
                    ("inviter_kem", Value::Bytes(voice.kem_pub().map_err(store)?)),
                    ("inviter_record", Value::Bytes(hex::decode(&voice.record_statement).map_err(store)?)),
                ]));
                (prow, text)
            }
        };
        self.proposing(&room_id, joiner, &pt).await;
        pass_steps::mark("offer:propose");
        let mut refused: Option<Refusal> = None;
        let mut sent = false;
        for rcpt in rcpts {
            match self.send_envelope(rcpt, &kem, &pt).await {
                Ok(id) => {
                    sent = true;
                    self.note(format!(
                        "proposal {} of room key {joiner} in {room_id} sent{} (envelope {id})",
                        row_hex(&prow),
                        if Some(rcpt) == node_rcpt { " to the joiner's node" } else { "" }
                    ));
                }
                Err(r) => {
                    self.note(format!("proposal {} of room key {joiner} in {room_id}: a copy was not sent: {r}", row_hex(&prow)));
                    if refused.is_none() {
                        refused = Some(r);
                    }
                }
            }
        }
        if let (false, Some(r)) = (sent, refused) {
            return Err(r);
        }
        // The same proposal, addressed to the joiner's PERSON and sealed to
        // the same room key (CIRISServer#962): how a joiner on 0.7.6 or
        // earlier, which neither claims nor opens mail addressed to its node
        // key, is reached when its person's mail is handed to it. The
        // person's other devices cannot open it (CIRISServer#1073: they log
        // `keys_tried=1`), and a 0.7.7 joiner that gets it beside the copy to
        // its node acts on whichever arrives first and skips the other
        // (`on_propose`: one acceptance per proposal). DROP this copy in the
        // first release after every field node reads mail addressed to its
        // node key (0.7.7 and later); until then a 0.7.7 inviter must still
        // reach an older joiner.
        if let Some(rcpt_person) = claimed_person.as_deref().and_then(identity_ref_thumbprint) {
            match self.send_envelope(rcpt_person, &kem, &pt).await {
                Ok(id) => self.note(format!(
                    "proposal {} of room key {joiner} in {room_id} also sent to the joiner's person (envelope {id})",
                    row_hex(&prow)
                )),
                Err(r) => self.note(format!("the proposal's copy to the joiner's person was not sent: {r}")),
            }
        }
        Ok(())
    }

    /// The joiner's side of the inviter's proposal of its room key: the
    /// person accepted the invitation ([`Self::answer`] kept the room), the
    /// proposal is for that room and names this node's room key there, so
    /// the room key signs the acceptance answering it and the answer goes
    /// back to the inviting voice.
    async fn on_propose(&self, v: &Value) -> Result<(), Refusal> {
        let room = text_of(v, "room").unwrap_or_default();
        let voices = self.voices().await?;
        // A room the person left while being seated: its key accepts no
        // proposal, so the seat does not conclude (CIRISServer#1071).
        if voices.left(&room).await.map_err(store)?.is_some() {
            return Err(Refusal::new(409, "membership.invite_not_found", format!("{room} was left on this device")));
        }
        let Some((inviter, inviter_kem)) = voices.accepted(&room).await.map_err(store)? else {
            return Err(Refusal::new(409, "membership.invite_not_found", format!("no accepted invitation for {room}")));
        };
        // CC 3.4 rc24 (CIRISServer#1023): the room key offered at accept
        // signs no acceptance for an inviter this node has refused since. An
        // accept from before 0.7.7 kept no claims: taken.
        let accepted_claims: Vec<String> = voices
            .kv
            .get(format!("accepted_claims/{room}").as_bytes())
            .await
            .ok()
            .flatten()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        match crate::peer_block::gate_claims(&self.engine, &accepted_claims).await {
            crate::peer_block::ClaimGate::Take => {}
            crate::peer_block::ClaimGate::Refused { .. } => {
                return Err(Refusal::new(409, "block.inviter_refused", format!("{room}: the inviter is refused here; the proposal is not accepted")));
            }
            crate::peer_block::ClaimGate::Waiting(_) => {
                return Err(Refusal::new(409, "block.refusal_undecided", format!("{room}: whether the inviter is refused waits; the proposal is not accepted yet")));
            }
            crate::peer_block::ClaimGate::Unreadable(e) => {
                return Err(Refusal::new(503, "block.refusal_unreadable", format!("{room}: {e}")));
            }
        }
        let voice = voices
            .get(&room)
            .await
            .map_err(store)?
            .ok_or_else(|| Refusal::new(409, "membership.invite_not_found", format!("no room key held for {room}")))?;
        let w = voice.writer().await.map_err(store)?;
        self.admit_carried(&bytes_of(v, "inviter_record").unwrap_or_default(), "the inviter's key record").await;
        let proposal = bytes_of(v, "proposal").unwrap_or_default();
        let p = rows::decode_statement(&proposal)
            .map_err(|e| said(400, "membership.acceptance_mismatch", "That answer doesn't match the invitation it names.", format!("the proposal: {e}")))?;
        if p.sub != w.iss() || text_of(&p.payload, "group").as_deref() != Some(room.as_str()) {
            return Err(said(
                409,
                "membership.acceptance_mismatch", "That answer doesn't match the invitation it names.",
                format!("the proposal names {} in {:?}; this node's room key there is {}", p.sub, text_of(&p.payload, "group"), w.iss()),
            ));
        }
        let signer = p.author.clone().unwrap_or_else(|| p.iss.clone());
        if signer != inviter || p.iss != inviter {
            return Err(said(409, "membership.acceptance_mismatch", "That answer doesn't match the invitation it names.", format!("the proposal is signed by {}, the invitation by {inviter}", p.iss)));
        }
        // One acceptance per proposal: the proposal arrives up to three
        // times (to this node, to the room key once it routes, and to the
        // person: CIRISServer#1073 keeps all three while older joiners are in
        // the field), and again when the inviter's outbox sends it after a
        // restart. Whichever arrives first is acted on; the rest are skipped.
        let pid = row_hex(&p.row_id);
        if voices.answered(&room).await.map_err(store)?.as_deref() == Some(pid.as_str()) {
            self.note(format!("proposal {pid} for {room} was already accepted here; this copy is skipped"));
            return Ok(());
        }
        self.admit_carried(&proposal, "the inviter's proposal of this room key").await;
        let d = pr::accept_invitation(
            &w.pen,
            GroupKind::Community,
            &room,
            &p.row_id.0,
            None,
            &RoomVoice::Private(&voice.head().map_err(store)?),
            &self.own_records(&w).await?,
            now_ms(),
        )
        .map_err(|e| write_failed("accept_invitation", e))?;
        let (acc_row, acc) = self.sign_put(&w, &d, "membership:acceptance").await?;
        self.note(format!("acceptance {} of proposal {} signed by {}", row_hex(&acc_row), row_hex(&p.row_id), w.iss()));
        let pt = cde::encode(&map(vec![
            ("t", t("answer")),
            ("room", t(&room)),
            ("accept", Value::Bool(true)),
            ("joiner", t(w.iss())),
            ("acceptance", Value::Bytes(acc)),
            ("record", Value::Bytes(hex::decode(&voice.record_statement).map_err(store)?)),
        ]));
        let rcpts = self.answer_rcpts(&room, &inviter).await?;
        let kem = hex::decode(&inviter_kem).map_err(store)?;
        // The proposal is what the yes was for: only the acceptance may go again.
        voices.forget_sent("answer", &room, None).await;
        self.send_to_each(&rcpts, &kem, &pt).await?;
        voices.put_answered(&room, &pid).await.map_err(store)?;
        Ok(())
    }

    // ─── The room-binding handshake and the in-room owner binding (rev 10) ──

    /// This node's key: its signer, its pen, and its key id (the id the
    /// claim's owner binding names, `Engine::local_derived_key_id`).
    async fn node_identity(&self) -> Result<(&LocalSigner, Pen, String), Refusal> {
        let node = self
            .engine
            .composite_signer("rooms in-room owner binding")
            .map_err(|e| write_failed("node signer", e))?;
        let key = ciris_persist::federation::edition2::produce::composite_public_key(node)
            .await
            .map_err(|e| write_failed("node key", e))?;
        let kid = thumbprint(&key);
        let pen = Pen { kid, iss: identity_ref(&kid) };
        let id = self
            .engine
            .local_derived_key_id()
            .await
            .map_err(|e| write_failed("node key id", e))?;
        if id != pen.iss {
            tracing::warn!(derived = %id, iss = %pen.iss, "rooms: the node's derived key id is not its identity reference");
        }
        Ok((node, pen, id))
    }

    /// The IN-ROOM OWNER BINDING of this node by `voice` (CC 3.1.3.2 via the
    /// kernel): `produce::owner_binding` drafted by the room key (author =
    /// the room key, `sub` = this node, `BindingScope::Community(room)`),
    /// concluded by this node's own voice: `further_voice` over the room
    /// key's statement, signed by the node (persist: the way an in-room
    /// binding concludes; `submit_owner_binding` is the federation binding's
    /// door and takes no other scope). Written once per voice; the
    /// statements are kept sealed beside the voice and returned to be
    /// carried. The room key's `key:record` (its voice-roster seat row, a
    /// voice of one key) is already held: [`Self::new_voice_for`] put it.
    async fn ensure_in_room_binding(&self, voice: &Voice) -> Result<Vec<Vec<u8>>, Refusal> {
        let voices = self.voices().await?;
        if let Some(sts) = voices.in_room(&voice.group).await.map_err(store)? {
            return Ok(sts);
        }
        let w = voice.writer().await.map_err(store)?;
        let (node, node_pen, node_id) = self.node_identity().await?;
        let scopes: Vec<String> = crate::auth::ownership::OWNER_BINDING_INFRA_SCOPES
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let d = pr::owner_binding(
            &w.pen,
            &node_id,
            &scopes,
            &ciris_persist::ask::produce::BindingScope::Community(&voice.group),
            now_ms(),
        )
        .map_err(|e| write_failed("owner_binding (in-room, by the room key)", e))?;
        let (row, st) = self.sign_put(&w, &d, "owner_binding (in-room, by the room key)").await?;
        let dir = self.engine.federation_directory();
        let nd = pr::further_voice(&st, &node_pen)
            .map_err(|e| write_failed("owner_binding node voice (in-room)", e))?;
        let sig = node
            .sign_composite(&nd.sig_structure)
            .await
            .map_err(|e| write_failed("owner_binding node voice (in-room)", e))?;
        self.put(&nd.assemble(sig), "owner_binding node voice (in-room)").await?;
        let concluded = seats::row_concluded(dir.as_ref(), &row).await;
        let sts = dir.edition2_voices(&row).await.map_err(store)?;
        // Persist 62.8.0: a row reads only from PROVEN statements. When the
        // binding does not conclude, say what each of its statements waits
        // on (`Engine::voice_readings`), and the same for the room key's
        // placement, which is what proves a further key of a voice.
        if !matches!(concluded, Ok(true)) {
            let why = self.engine.voice_readings(&row.0).await;
            tracing::warn!(row = %row_hex(&row), signer_kid = %identity_ref(&w.pen.kid), iss = %w.iss(), why = ?why,
                "rooms: the in-room owner binding does not conclude; what each statement's proof waits on");
        }
        self.note(format!(
            "in-room owner binding {} of node {node_id} by room key {} in {}: {} statement(s), row_concluded {concluded:?}",
            row_hex(&row),
            w.iss(),
            voice.group,
            sts.len()
        ));
        voices.put_in_room(&voice.group, &sts).await.map_err(store)?;
        self.bindings.note_node(&voice.group, w.iss(), &node_id);
        Ok(sts)
    }

    /// Note a carried in-room owner binding: its room key names its node.
    fn note_in_room_binding(&self, st: &[u8]) {
        if let Some((author, node, room)) = crate::room_binding::in_room_binding_of(st) {
            self.bindings.note_node(&room, &author, &node);
        }
    }

    /// **This node's key record and its route** (its `identity:occurrence`
    /// rows): what another node needs to dial this one. CC 5.4.6: an owned
    /// node's route is handed by its owner, inside the sealed request, the
    /// acceptance and a room's sealed rows, and served by no forwarder. With
    /// it the other side can name this node to edge (`want_peer`) and reach
    /// it through a relay; without it two NAT'd members of a private room
    /// hold no link, and the room's rows cross nowhere else.
    async fn node_route_rows(&self) -> Result<Vec<Vec<u8>>, Refusal> {
        let Some(node) = crate::node_key::wire_identity().map(str::to_owned) else {
            return Ok(Vec::new());
        };
        let dir = self.engine.federation_directory();
        let mut out = Vec::new();
        if let Some(st) = dir.edition2_statements_about("key:record", &node).await.map_err(store)?.into_iter().next() {
            out.push(st);
        }
        let fam = ciris_verify_core::namespace_match::family_id(
            ciris_persist::federation::edition2::occurrence::OCCURRENCE_FAMILY,
        );
        for id in rows::rows_about_in_family(dir.as_ref(), &fam, &node).await.map_err(store)? {
            out.extend(dir.edition2_voices(&id).await.map_err(store)?);
        }
        Ok(out)
    }

    /// The rows the other side needs to read this voice's bindings: the
    /// in-room owner binding, the room key's record, the person's record,
    /// the person's device rows on this node, and this node's key record and
    /// route (so the member's node can dial this one).
    async fn binding_rows(&self, person: &Writer, voice: &Voice) -> Result<Vec<Vec<u8>>, Refusal> {
        let mut out = self.ensure_in_room_binding(voice).await?;
        out.push(hex::decode(&voice.record_statement).map_err(store)?);
        out.extend(self.device_rows(person).await?);
        out.extend(self.node_route_rows().await?);
        Ok(out)
    }

    /// Send `rows` to a room key, as few `t: "rows"` envelopes as fit.
    async fn send_rows(&self, room: &str, rcpt: [u8; 32], kem: &[u8], rows: &[Vec<u8>]) -> Result<(), Refusal> {
        const BUDGET: usize = 40 * 1024;
        let mut batch: Vec<Value> = Vec::new();
        let mut size = 0;
        let flush = |batch: Vec<Value>| map(vec![("t", t("rows")), ("room", t(room)), ("rows", Value::Array(batch))]);
        for st in rows {
            if size + st.len() > BUDGET && !batch.is_empty() {
                self.send_envelope(rcpt, kem, &cde::encode(&flush(std::mem::take(&mut batch)))).await?;
                size = 0;
            }
            size += st.len();
            batch.push(Value::Bytes(st.clone()));
        }
        if !batch.is_empty() {
            self.send_envelope(rcpt, kem, &cde::encode(&flush(batch))).await?;
        }
        Ok(())
    }

    /// **Where mail for the room key `key` in `room` is addressed**
    /// (CIRISServer#1073), first address first. A key seated in the room:
    /// the key itself. A key not seated yet (a joiner's, until the widening
    /// that seats it counts): the node its in-room owner binding names, when
    /// this node noted one, AND the key itself. The mailbox routes a room key
    /// only to a node its store places in the key's room (edge `mail_claim`),
    /// so mail addressed to an unseated key waited until the key was seated
    /// (for the proposal that seats it: for ever); a node's own key routes at
    /// once. The envelope is sealed to the room key either way: only its
    /// holder opens it.
    ///
    /// The key's own address stays beside the node's for joiners on 0.7.6
    /// or earlier, which neither claim nor open mail addressed to their node
    /// key. It may be dropped in the first release after every field node
    /// reads mail to its node key (0.7.7 and later); a 0.7.7 joiner reads
    /// the second copy as a repeat.
    async fn rcpts_for_key(&self, room: &str, key: &str) -> Vec<[u8; 32]> {
        let mut out = Vec::new();
        let seated = matches!(self.view(room).await, Ok(Some(v)) if v.roster.iter().any(|k| k == key));
        if !seated {
            if let Some(node) = self.bindings.noted_node(room, key).as_deref().and_then(identity_ref_thumbprint) {
                out.push(node);
            }
        }
        if let Some(k) = identity_ref_thumbprint(key) {
            if !out.contains(&k) {
                out.push(k);
            }
        }
        out
    }

    /// Where an answer to an invitation goes: to the inviter's room key and,
    /// while this node can't place that key in the room, to the node its in-room
    /// owner binding (carried in the invitation) names, as
    /// [`Self::rcpts_for_key`]. A founder's key is placed by the founding. Any
    /// other member's is not: the invitation carries neither the founder's key
    /// record nor the rows that seated the inviter, so the answer waited for ever
    /// and only the founder could invite (CIRISServer#1142). A node from 0.7.7
    /// on opens mail to its node key with the room keys it holds.
    ///
    /// # Errors
    /// The inviter is no identity reference.
    async fn answer_rcpts(&self, room: &str, inviter: &str) -> Result<Vec<[u8; 32]>, Refusal> {
        let to = self.rcpts_for_key(room, inviter).await;
        if to.is_empty() {
            return Err(store("the inviter is not an identity reference"));
        }
        Ok(to)
    }

    /// Send `pt`, sealed to `kem`, to each of `rcpts`. Answers the first
    /// envelope's id.
    ///
    /// # Errors
    /// No copy was sent.
    async fn send_to_each(&self, rcpts: &[[u8; 32]], kem: &[u8], pt: &[u8]) -> Result<String, Refusal> {
        let mut first: Option<String> = None;
        let mut refused: Option<Refusal> = None;
        for rcpt in rcpts {
            match self.send_envelope(*rcpt, kem, pt).await {
                Ok(id) => {
                    first.get_or_insert(id);
                }
                Err(r) => refused = Some(r),
            }
        }
        first.ok_or_else(|| refused.unwrap_or_else(|| store("a letter with no address")))
    }

    /// Send binding flows (`RoomSealed`) from this node's voice to a room key
    /// (also to its node while it is not seated, [`Self::rcpts_for_key`]).
    /// Answers the first envelope's id; refused only when no copy was sent.
    /// `person`: who is behind `to`, for a key that is not seated yet: a joiner
    /// before 0.7.7 reads neither of those addresses until it is, and is reached
    /// by its person's (as `on_key_offer`'s third copy, and for as long).
    async fn send_flows(&self, room: &str, from: &str, to: &str, sealed: &RoomSealed, person: Option<&str>) -> Result<String, Refusal> {
        let mut rcpts = self.rcpts_for_key(room, to).await;
        if let Some(p) = person.and_then(identity_ref_thumbprint) {
            let seated = matches!(self.view(room).await, Ok(Some(v)) if v.roster.iter().any(|k| k == to));
            if !seated && !rcpts.contains(&p) {
                rcpts.push(p);
            }
        }
        if rcpts.is_empty() {
            return Err(store("a room key that is no identity reference"));
        }
        let kem = self
            .kem_of(to)
            .await?
            .ok_or_else(|| Refusal::new(409, "binding.room_key_record_not_held", to.to_owned()))?;
        let enc = sealed.encode().map_err(|e| write_failed("binding flows", format!("{e:?}")))?;
        let m = map(vec![("t", t("binding")), ("room", t(room)), ("from", t(from)), ("sealed", Value::Bytes(enc))]);
        let pt = cde::encode(&m);
        let mut first: Option<Result<String, Refusal>> = None;
        for rcpt in rcpts {
            let sent = self.send_envelope(rcpt, &kem, &pt).await;
            let have_one = matches!(first, Some(Ok(_)));
            match sent {
                Err(e) if have_one => self.note(format!("binding: a second copy to {to} in {room} not sent: {e}")),
                Ok(_) if have_one => {}
                r => first = Some(r),
            }
        }
        first.unwrap_or_else(|| Err(store("a room key that is no identity reference")))
    }

    /// The seat commitment on a room key's held record.
    async fn seat_commitment_of(&self, key: &str) -> Result<Option<Digest32>, Refusal> {
        let dir = self.engine.federation_directory();
        let held = dir.edition2_statements_about("key:record", key).await.map_err(store)?;
        Ok(held.iter().find_map(|st| {
            let r = rows::decode_statement(st).ok()?;
            digest_of_ref(r.payload.get_text("seat_commitment")?)
        }))
    }

    /// The second flow for every claim heard and not yet challenged: the
    /// challenge to the claimed person's binding key (the
    /// `room_binding_xwing_pubkey` of a live device occurrence of theirs),
    /// with this voice's own claim, after this voice's rows. A claim whose
    /// person has no live device held here waits for the next pass.
    async fn advance_bindings(&self, person: &Writer) {
        for (room, key, claimed) in self.bindings.unchallenged() {
            let voice = match self.voices().await {
                Ok(vs) => match vs.get(&room).await {
                    Ok(Some(v)) if v.person == person.iss() => v,
                    _ => continue,
                },
                Err(_) => continue,
            };
            let dir = self.engine.federation_directory();
            let devices = seats::devices_of(dir.as_ref(), &claimed, false, ciris_persist::ask::seats::Reader::of_keys(crate::rooms::own_keys().as_ref())).await;
            pass_steps::mark("bindings:devices_of");
            // The device the claiming key speaks from, when its claim named
            // it: a person with several devices answers a challenge only
            // with the binding key of the device that holds the claiming
            // room key (CIRISServer#991: a challenge sealed to the person's
            // other device was never answered, and the joiner never sat).
            let claimed_device = claimed_devices().lock().unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&(room.clone(), key.clone())).cloned();
            let Some(bk) = devices
                .as_ref()
                .ok()
                .and_then(|ds| {
                    claimed_device
                        .as_deref()
                        .and_then(|cd| ds.iter().find(|d| d.live && d.key == cd && d.room_binding_xwing_pubkey.is_some()))
                        .or_else(|| ds.iter().find(|d| d.live && d.room_binding_xwing_pubkey.is_some()))
                })
                .and_then(|d| d.room_binding_xwing_pubkey.clone())
            else {
                self.note(format!(
                    "binding: no live device of {claimed} carries a binding key here yet ({:?}); challenge to {key} waits",
                    devices.map(|ds| ds
                        .iter()
                        .map(|d| (d.key.clone(), d.live, d.occurrence_row.map(|r| row_hex(&r)), d.room_binding_xwing_pubkey.as_ref().map(Vec::len)))
                        .collect::<Vec<_>>())
                ));
                continue;
            };
            let (ct, ss) = match binding_challenge(&bk) {
                Ok(c) => c,
                Err(e) => {
                    self.note(format!("binding: challenge to {key} not made: {e:?}"));
                    continue;
                }
            };
            let Ok(w) = voice.writer().await else { continue };
            self.bindings.set_pending(
                &room,
                &key,
                crate::room_binding::Pending { challenge: ct.clone(), secret: ss, person: claimed.clone(), binding_key: bk },
            );
            // The joiner's node too while its key is not seated
            // (CIRISServer#1073).
            let rcpts = self.rcpts_for_key(&room, &key).await;
            let kem = self.kem_of(&key).await.ok().flatten();
            pass_steps::mark("bindings:rcpts");
            let (false, Some(kem)) = (rcpts.is_empty(), kem) else {
                self.note(format!("binding: no record held for {key}; challenge waits"));
                self.bindings.drop_pending(&room, &key);
                continue;
            };
            match self.binding_rows(person, &voice).await {
                Ok(rows_) => {
                    for rcpt in &rcpts {
                        if let Err(e) = self.send_rows(&room, *rcpt, &kem, &rows_).await {
                            self.note(format!("binding: rows to {key} not sent: {e}"));
                        }
                    }
                }
                Err(e) => self.note(format!("binding: rows for {key} not read: {e}")),
            }
            pass_steps::mark("bindings:rows");
            let flows = RoomSealed {
                claim: Some(BindingClaim { person: person.iss().to_owned(), occurrence: self.own_device_occurrence(person.iss()).await }),
                challenge: Some(ct),
                ..RoomSealed::default()
            };
            match self.send_flows(&room, w.iss(), &key, &flows, Some(claimed.as_str())).await {
                Ok(id) => self.note(format!("binding: claim + challenge sent to {key} in {room} (envelope {id})")),
                Err(e) => {
                    self.note(format!("binding: challenge to {key} not sent: {e}"));
                    self.bindings.drop_pending(&room, &key);
                }
            }
        }
    }

    /// A `t: "binding"` envelope to one of this node's voices: a claim is
    /// noted (answered by [`Self::advance_bindings`]), a challenge is
    /// answered with a confirmation, a confirmation is opened against the
    /// challenge this node made ([`crate::room_binding::OpenedBindings::open_confirmation`]).
    async fn on_binding(&self, person: &Writer, v: &Value) -> Result<(), Refusal> {
        let room = text_of(v, "room").unwrap_or_default();
        let from = text_of(v, "from").unwrap_or_default();
        let sealed = bytes_of(v, "sealed").unwrap_or_default();
        let flows = RoomSealed::decode(&sealed)
            .map_err(|e| Refusal::new(400, "binding.flows_malformed", format!("{e:?}")))?;
        let voices = self.voices().await?;
        let voice = voices
            .get(&room)
            .await
            .map_err(store)?
            .filter(|x| x.person == person.iss())
            .ok_or_else(|| not_a_member(&room))?;
        let w = voice.writer().await.map_err(store)?;
        let from_kid = identity_ref_thumbprint(&from).ok_or_else(|| store("from is no identity reference"))?;
        if let Some(c) = &flows.claim {
            for st in &c.occurrence {
                self.admit_carried(st, "a claimed occurrence").await;
            }
            self.note_claimed_device(&room, &from, &c.occurrence);
            self.bindings.claim(&room, &from, &c.person);
            self.note(format!("binding claim heard: {from} in {room} claims {}", c.person));
        }
        let mut reply = RoomSealed::default();
        if let Some(ct) = &flows.challenge {
            let bsk = voices.binding(person.iss()).await.map_err(store)?;
            let bpub = bsk.public_key().as_bytes().to_vec();
            let ss = binding_challenge_secret(&bsk, ct)
                .map_err(|e| Refusal::new(400, "binding.challenge_malformed", format!("{e:?}")))?;
            let mine = self
                .seat_commitment_of(w.iss())
                .await?
                .ok_or_else(|| store("this voice's record carries no seat commitment"))?;
            let kem = self
                .kem_of(&from)
                .await?
                .ok_or_else(|| Refusal::new(409, "binding.room_key_record_not_held", from.clone()))?;
            let ctx = BindingContext {
                room: &room,
                room_key: w.pen.kid,
                addressee_key: from_kid,
                seat_commitment: mine,
                binding_key: &bpub,
            };
            let nonce = h32(&voice.nonce).map_err(store)?;
            let conf = binding_confirm(&ConfirmInput {
                context: &ctx,
                challenge: ct,
                challenge_secret: &ss,
                addressee_kem_key: &kem,
                opening: &BindingOpening { person: person.iss().to_owned(), nonce },
            })
            .map_err(|e| write_failed("binding confirmation", format!("{e:?}")))?;
            reply.confirmation = Some(conf);
        }
        if let Some(conf) = &flows.confirmation {
            let p = self
                .bindings
                .pending(&room, &from)
                .ok_or_else(|| Refusal::new(409, "binding.no_challenge_out", from.clone()))?;
            let theirs = self
                .seat_commitment_of(&from)
                .await?
                .ok_or_else(|| Refusal::new(409, "binding.room_key_record_not_held", from.clone()))?;
            let ctx = BindingContext {
                room: &room,
                room_key: from_kid,
                addressee_key: w.pen.kid,
                seat_commitment: theirs,
                binding_key: &p.binding_key,
            };
            let xw = voice.xwing().map_err(store)?;
            let opened = self.bindings.open_confirmation(&from, &ctx, conf, &p.challenge, &p.secret, &xw, &p.person);
            self.bindings.drop_pending(&room, &from);
            match opened {
                Ok(b) => {
                    self.note(format!("binding opened: {from} in {room} is {}", b.person));
                    self.names_seen_in(&room);
                    // Kept across a restart, and a call already live in this
                    // room learns the member's node now.
                    self.sync_bindings().await;
                    self.calls().roster_may_have_changed(&room).await;
                }
                Err(e) => self.note(format!("binding: the confirmation from {from} did not open: {e:?}")),
            }
        }
        if reply.confirmation.is_some() {
            // The rows the challenger needs to read this voice: sent before
            // the confirmation (the in-room owner binding, the record, the
            // person's device rows).
            if let (Some(rcpt), Some(kem)) = (identity_ref_thumbprint(&from), self.kem_of(&from).await?) {
                let rows_ = self.binding_rows(person, &voice).await?;
                self.send_rows(&room, rcpt, &kem, &rows_).await?;
            }
            let id = self.send_flows(&room, w.iss(), &from, &reply, None).await?;
            self.note(format!("binding: confirmation sent to {from} in {room} (envelope {id})"));
        }
        Ok(())
    }

    /// Remove `member` (a key on the roster) by this voice's counted removal;
    /// every key held for the room closes for sealing, so the next write
    /// mints a new epoch the removed key is not granted.
    pub async fn remove(&self, room: &RoomView, person: &Writer, member: &str) -> Result<RowId, Refusal> {
        let (w, voice) = self.writer_in(room, person).await?;
        if !room.roster.iter().any(|k| k == member) {
            return Err(Refusal::new(404, "community.not_a_member", member.to_owned()));
        }
        let (head, further_heads) = self.heads(&room.group).await?;
        let at = now_ms();
        let vhead = voice.as_ref().map(Voice::head).transpose().map_err(store)?;
        let speaks = self.speaks_as(&w, vhead.as_ref()).await?;
        // Persist names every resignation of the room here too (CC 3.1.3.2,
        // CIRISServer#1071), in every room kind.
        let mut cites = self.counted_cites(room, &all_heads(&head, &further_heads)).await?;
        for r in self.reports_to_name(&room.group, member).await {
            if !cites.contains(&r) {
                cites.push(r);
            }
        }
        cites.sort_unstable();
        let change = Change {
            kind: GroupKind::Community,
            group: &room.group,
            member,
            head: &head,
            further_heads: &further_heads,
            effective_at_ms: at,
            asserted_at_ms: at,
            voice: speaks.room_voice(),
            voice_entries: voice_entries(&cites),
        };
        // What they wrote until now stays (CC 3.1.3.2, #1134).
        let wrote = self.wrote_here(&room.group, member).await;
        let d = pr::counted_removal(&w.pen, &change, at, &wrote, None)
            .map_err(|e| write_failed("counted_removal", e))?;
        let (id, _) = self.sign_put(&w, &d, "counted_removal").await?;
        // Kernel 0.6 (c252875, seat.rs `policy_in_force`, `removal_floor_met`):
        // a community's removal is counted over the members LESS the key it
        // removes, that key is no voice, and it takes at least two voices
        // besides it (the community floor, CC 4.5.13 / CC 3.1.3.2). A removal
        // short of that is PENDING and the key stays on the roster (in a
        // two-member room it can never conclude). Nothing is closed then (a
        // fresh epoch would be wrapped to the key still seated); the caller
        // is told the change waits.
        let still = self
            .view(&room.group)
            .await?
            .is_some_and(|v| v.roster.iter().any(|k| k == member));
        if still {
            let dir = self.engine.federation_directory();
            let pending = match seats::group_id32(&room.group) {
                Some(g) => format!("{:?}", seats::pending_of(dir.as_ref(), &g).await),
                None => "no group id".to_owned(),
            };
            self.note(format!("removal {} of {member} in {} is pending: {pending}", row_hex(&id), room.group));
            if room.private {
                let others: Vec<String> = room.roster.iter().filter(|k| **k != w.iss()).cloned().collect();
                let sts = self.voices_of_row(&id).await?;
                self.carry_to(&room.group, &others, &sts).await;
            }
            return Err(said(
                409,
                "community.quorum_pending",
                "The room's rule needs more signatures before this change takes effect.",
                format!("removal {} of {member} is not counted yet: {pending}", row_hex(&id)),
            ));
        }
        if room.private {
            self.close_for_removal(&room.group, &id).await?;
        }
        Ok(id)
    }

    /// Resign from a room (the leaver's own act). The route leaves by
    /// [`Self::leave_room`], which never fails (CIRISServer#1071).
    pub async fn leave(&self, room: &RoomView, person: &Writer) -> Result<RowId, Refusal> {
        let (w, voice) = self.writer_in(room, person).await?;
        Ok(self.resign_as(room, &w, voice.as_ref()).await?.0)
    }

    /// Sign and put the resignation of `w` (the person in a public room, the
    /// person's room key `voice` in a private one): the row and its statement.
    async fn resign_as(&self, room: &RoomView, w: &Writer, voice: Option<&Voice>) -> Result<(RowId, Vec<u8>), Refusal> {
        let head = self.head(&room.group).await?;
        // What they wrote until now stays (CC 3.1.3.2, #1134).
        let trusted = self.wrote_here(&room.group, &w.pen.iss).await;
        let vh = match voice {
            Some(v) => Some(v.head().map_err(store)?),
            None => None,
        };
        let mut cites = self.reports_to_name(&room.group, w.iss()).await;
        // A public room's resignation names the head of the signer's own device
        // list where the others have it. A key on no list, an agent's, names none
        // (CC 2.6.1.4, #1172); a person's later device names it all the same: its
        // word is the person's by that list alone, and the others get it later.
        let named = match &vh {
            Some(_) => None,
            None => {
                let gid = seats::group_id32(&room.group).ok_or_else(|| Refusal::new(404, "community.not_found", room.group.clone()))?;
                let key = identity_ref(&w.pen.kid);
                let own = match self.speaks_as(w, None).await? {
                    SpeaksAs::Roster(own) => Some(own),
                    _ => None,
                };
                let told = seats::voice_to_name(self.engine.federation_directory().as_ref(), &gid, &key)
                    .await
                    .map_err(|e| store(format!("voice_to_name({key}): {e}")))?;
                let head = told.or_else(|| own.as_ref().filter(|_| key != w.pen.iss).map(|o| o.head));
                if let Some(o) = own.filter(|_| head.is_some()) {
                    cites.extend(o.cites);
                }
                head
            }
        };
        cites.sort_unstable();
        cites.dedup();
        let refs = match &vh {
            Some(vh) => ResignRefs::PrivateRoom { head: &head, voice: vh, cites: &cites, trusted_through: &trusted },
            None => ResignRefs::PublicRoom { head: &head, voice: named.as_ref(), cites: &cites, trusted_through: &trusted },
        };
        let d = pr::resign(&w.pen, GroupKind::Community, &room.group, &refs, None, now_ms())
            .map_err(|e| write_failed("resign", e))?;
        let (row, st) = self.sign_put(w, &d, "resign").await?;
        // The accepted invitation is settled: a person who left is not
        // "still being added" (client dial 12-12: every send after a leave
        // answered 409 community.seating until the invitation's life ended,
        // because the record is otherwise dropped only when a route asks
        // while the key is seated).
        if let Ok(voices) = self.voices().await {
            if let Err(e) = voices.drop_accepted(&room.group).await {
                tracing::debug!(error = %e, room = %room.group, "rooms: the accepted invitation of a room this person left is not dropped");
            }
        }
        tracing::info!(room = %room.group, row = %row_hex(&row), "rooms: this person left the room (resignation signed)");
        Ok((row, st))
    }

    async fn note_removal(&self, group: &str) -> Result<(), Refusal> {
        let rid = RoomId(group.to_owned());
        let g = self.keys().await?;
        g.k().require_fresh_epoch(&rid).await.map_err(keys_err)
    }

    /// The epoch of `person`'s current key in a private room (`None`: none
    /// open; the next write mints).
    pub async fn current_epoch(&self, room: &RoomView, person: &str) -> Result<Option<u64>, Refusal> {
        let Some(v) = self.voices().await?.get(&room.group).await.map_err(store)? else {
            return Ok(None);
        };
        if v.person != person {
            return Ok(None);
        }
        let minter = self.writes_as(&room.group, &v.writer().await.map_err(store)?).await;
        let rid = RoomId(room.group.clone());
        let g = self.keys().await?;
        g.k().ensure_loaded(&rid).await.map_err(keys_err)?;
        Ok(g.k().current_key(&rid, &minter).map(|(n, _)| n.epoch))
    }

    // ─── Files ──────────────────────────────────────────────────────────────

    /// Write a `file:v1` row (persist's `ask::produce::file_row`: `digest`,
    /// `size`, and `format`/`name` in clear in a public room or `epoch`,
    /// `minter`, `sealed` in a private one; no bytes member), then keep its
    /// bytes on persist's blob plane (`Engine::put_file_bytes`: kept only
    /// when they hash to the row's `digest`; cut when the row is withdrawn
    /// or recanted). In a private room the blob is the bytes sealed under the
    /// writer's current room key. A blob past [`MAX_INLINE_BLOB_BYTES`] would
    /// be a chunked file (`stream_id`), which persist 62.0 does not serve:
    /// refused `files_chunked_not_served`.
    pub async fn put_file(
        &self,
        room: &RoomView,
        person: &Writer,
        name: &str,
        format: &str,
        data: &[u8],
    ) -> Result<RowId, Refusal> {
        use ciris_persist::ask::blobs::PutOutcome;
        use ciris_persist::ask::produce::{FileAddress, FileBody};
        if data.is_empty() {
            return Err(Refusal::new(400, "files.empty", "A file can't be empty."));
        }
        if data.len() > CHUNKED_FROM_BYTES {
            return self.put_chunked_file(room, person, name, format, data).await;
        }
        shaped_link_allows(self.mesh.as_deref(), data.len() as u64)?;
        disk_allows(data.len() as u64)?;
        let (w, voice) = self.writer_in(room, person).await?;
        // The blob: the bytes (public), or the bytes sealed under the
        // writer's own current key (private).
        let blob = match &voice {
            None => data.to_vec(),
            Some(v) => {
                let (sb, _, _) = self
                    .body_for(room, &w, Some(v), FILE_DIMENSION, &Value::Bytes(data.to_vec()))
                    .await?;
                bytes_of(&sb, "sealed").ok_or_else(|| write_failed("file:v1 seal", "no sealed bytes"))?
            }
        };
        if blob.len() > MAX_INLINE_BLOB_BYTES {
            return Err(chunked_not_served(blob.len()));
        }
        let head = self.head(&room.group).await?;
        let digest = format!("sha256:{}", hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&blob)));
        let vhead = voice.as_ref().map(Voice::head).transpose().map_err(store)?;
        let speaks = self.speaks_as(&w, vhead.as_ref()).await?;
        let facts = ContentFacts {
            kind: GroupKind::Community,
            group: &room.group,
            head: &head,
            prev: None,
            further_prev: &[],
            answers: None,
            voice: speaks.room_voice(),
            asserted_at_ms: now_ms(),
        };
        let d = if let Some(v) = &voice {
            let inner = map(vec![("name", t(name)), ("format", t(format))]);
            let (sealed_body, _, _) = self.body_for(room, &w, Some(v), FILE_DIMENSION, &inner).await?;
            let epoch = sealed_body
                .get_text("epoch")
                .and_then(Value::as_u64)
                .ok_or_else(|| write_failed("file:v1 seal", "no epoch"))?;
            let minter = text_of(&sealed_body, "minter").ok_or_else(|| write_failed("file:v1 seal", "no minter"))?;
            let sealed = bytes_of(&sealed_body, "sealed").ok_or_else(|| write_failed("file:v1 seal", "no sealed"))?;
            pr::file_row(
                &w.pen,
                FileAddress::Digest(&digest),
                // The size of the bytes at the address: the SEALED blob (edge
                // plans the pull's stored length from it; the plaintext
                // length would make every pulled blob read as bad).
                blob.len() as u64,
                // 62.0.3: a file of at most FILE_BYTES_IN_ROW_MAX carries its
                // bytes in the row (and only such a file does).
                (blob.len() as u64 <= ciris_persist::ask::produce::FILE_BYTES_IN_ROW_MAX).then_some(&blob[..]),
                &FileBody::Private { epoch, minter: &minter, sealed: &sealed },
                &facts,
            )
        } else {
            pr::file_row(
                &w.pen,
                FileAddress::Digest(&digest),
                data.len() as u64,
                (data.len() as u64 <= ciris_persist::ask::produce::FILE_BYTES_IN_ROW_MAX).then_some(data),
                &FileBody::Public { format, name, codec: None },
                &facts,
            )
        }
        .map_err(|e| write_failed("file_row (file:v1)", e))?;
        let row = self.sign_put_blind(&w, &d, "file_row (file:v1)").await?;
        let kept = self.engine.put_file_bytes(&row, &blob).await;
        self.wake().await;
        match kept {
            Ok(PutOutcome::Stored(_) | PutOutcome::AlreadyHeld(_)) => {
                tracing::info!(room = %room.group, row = %row_hex(&row), size = blob.len(), "rooms: a file's bytes are kept");
                // A private room's file is found by the other members' nodes
                // through its holders' `here` receipts: without one from the
                // node that kept the bytes, a pull ends
                // `blob_no_candidate_holder` (CIRISServer#934, persist #1312).
                if room.private && blob.len() as u64 > ciris_persist::ask::produce::FILE_BYTES_IN_ROW_MAX {
                    if let Err(e) = self.sign_blob_receipt_in(&room.group, &row, None, true).await {
                        tracing::warn!(room = %room.group, row = %row_hex(&row), error = %e,
                            "rooms: the holder's receipt for a kept file was not signed; other devices cannot find it yet");
                    }
                }
                Ok(row)
            }
            Ok(PutOutcome::ChunkedNotServed) => Err(chunked_not_served(blob.len())),
            Ok(other) => Err(Refusal::new(
                500,
                "files.bytes_not_kept",
                format!("persist did not keep the bytes of file row {}: {other:?}", row_hex(&row)),
            )),
            Err(e) => Err(said(503, "files.blob_plane_failed", "File storage isn't available on this device.", format!("put_file_bytes: {e}"))),
        }
    }

    /// The bytes of the file row `row` in `room`, read from persist's blob
    /// plane (`ask::blobs::get` at the row's `digest`), checked against the
    /// digest here, and opened under the room key in a private room.
    /// A room file past one blob (persist 62.2 chunks, edge 47.1.0's chunked
    /// pull): a `file:v1` row addressed by a fresh stream id (`file-` and 64
    /// hex), its bytes planned into chunks (`ask::chunks::plan_file`), sealed
    /// in a private room under the stream key the writer's current room key
    /// derives for that stream (`Rooms::stream_dek`, the key's epoch), and
    /// kept with the manifest and its signed head (edge
    /// `PersistStore::keep_planned`). The row states the STORED size. This
    /// node then signs its `here` so other nodes find it as a holder.
    async fn put_chunked_file(
        &self,
        room: &RoomView,
        person: &Writer,
        name: &str,
        format: &str,
        data: &[u8],
    ) -> Result<RowId, Refusal> {
        use ciris_persist::ask::chunks::{plan_file, StreamKey, DEFAULT_CHUNK_BYTES};
        use ciris_persist::ask::produce::{FileAddress, FileBody};
        shaped_link_allows(self.mesh.as_deref(), data.len() as u64)?;
        disk_allows(data.len() as u64)?;
        let (w, voice) = self.writer_in(room, person).await?;
        let sid_bytes = rand32().map_err(store)?;
        let stream_id = format!("file-{}", hex::encode(sid_bytes));
        let head = self.head(&room.group).await?;
        let vhead = voice.as_ref().map(Voice::head).transpose().map_err(store)?;
        let speaks = self.speaks_as(&w, vhead.as_ref()).await?;
        let facts = ContentFacts {
            kind: GroupKind::Community,
            group: &room.group,
            head: &head,
            prev: None,
            further_prev: &[],
            answers: None,
            voice: speaks.room_voice(),
            asserted_at_ms: now_ms(),
        };
        let (key, sealed_parts) = match &voice {
            None => (None, None),
            Some(v) => {
                let inner = map(vec![("name", t(name)), ("format", t(format))]);
                let (sealed_body, _, _) = self.body_for(room, &w, Some(v), FILE_DIMENSION, &inner).await?;
                let epoch = sealed_body
                    .get_text("epoch")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| write_failed("file:v1 seal", "no epoch"))?;
                let minter = text_of(&sealed_body, "minter").ok_or_else(|| write_failed("file:v1 seal", "no minter"))?;
                let sealed = bytes_of(&sealed_body, "sealed").ok_or_else(|| write_failed("file:v1 seal", "no sealed"))?;
                let rid = RoomId(room.group.clone());
                let dek = {
                    let g = self.keys().await?;
                    g.k().ensure_loaded(&rid).await.map_err(keys_err)?;
                    let kname = KeyName { room: rid, minter: minter.clone(), epoch };
                    let handle = g
                        .k()
                        .keys_under(&kname)
                        .into_iter()
                        .next()
                        .ok_or_else(|| write_failed("chunked file", "the room key the descriptor is sealed under is not held"))?;
                    *g.k().stream_dek(&handle, &sid_bytes).map_err(keys_err)?.as_bytes()
                };
                (Some(StreamKey { dek, epoch }), Some((epoch, minter, sealed)))
            }
        };
        let plan = plan_file(&stream_id, data, DEFAULT_CHUNK_BYTES, key.as_ref())
            .map_err(|e| write_failed("plan_file (chunked file)", e))?;
        let d = match &sealed_parts {
            Some((epoch, minter, sealed)) => pr::file_row(
                &w.pen,
                FileAddress::Stream(&stream_id),
                plan.size,
                None,
                &FileBody::Private { epoch: *epoch, minter, sealed },
                &facts,
            ),
            None => pr::file_row(
                &w.pen,
                FileAddress::Stream(&stream_id),
                plan.size,
                None,
                &FileBody::Public { format, name, codec: None },
                &facts,
            ),
        }
        .map_err(|e| write_failed("file_row (file:v1, chunked)", e))?;
        let row = self.sign_put_blind(&w, &d, "file_row (file:v1, chunked)").await?;
        // The stream's head is the FILE ROW SIGNER's (persist refuses another
        // `NotTheHead`): this writer's key signs it, then the manifest and
        // every chunk are kept through persist's doors.
        {
            use ciris_persist::ask::chunks::{ChunkOutcome, ManifestOutcome};
            let fail = |what: String| said(503, "files.blob_plane_failed", "File storage isn't available on this device.", what);
            let leaves = plan.leaves();
            let sth = ciris_persist::federation::stream_sth::produce_stream_sth(
                w.signer(),
                &stream_id,
                &leaves,
                leaves.len() as u64,
                chrono::Utc::now(),
            )
            .await
            .map_err(|e| fail(format!("produce_stream_sth: {e}")))?;
            match self.engine.put_file_manifest(&row, &plan.manifest, &sth).await {
                Ok(ManifestOutcome::Stored(_) | ManifestOutcome::AlreadyHeld(_)) => {}
                Ok(other) => return Err(fail(format!("put_file_manifest: {other:?}"))),
                Err(e) => return Err(fail(format!("put_file_manifest: {e}"))),
            }
            for (seq, c) in plan.chunks.iter().enumerate() {
                match self.engine.put_file_chunk(&row, seq as u64, c).await {
                    Ok(ChunkOutcome::Stored(_) | ChunkOutcome::AlreadyHeld(_)) => {}
                    Ok(other) => return Err(fail(format!("put_file_chunk {seq}: {other:?}"))),
                    Err(e) => return Err(fail(format!("put_file_chunk {seq}: {e}"))),
                }
            }
        }
        let erow = ciris_edge::store_port::RowId(row.0);
        tracing::info!(room = %room.group, row = %row_hex(&row), chunks = plan.chunks.len(), stored = plan.size, plain = data.len(),
            "rooms: a chunked file's manifest and chunks are kept");
        if room.private {
            if let Err(e) = self.sign_blob_receipt_in(&room.group, &row, None, true).await {
                tracing::warn!(room = %room.group, row = %row_hex(&row), error = %e,
                    "rooms: the holder's receipt for a chunked file was not signed; other devices cannot find it yet");
            }
        } else {
            use ciris_edge::store_port::{BlobId, OwnReceipt, ReceiptState, StorePort};
            // A clear scope's receipts are the NODE key's.
            let pstore = match crate::node_key::node_engine(&self.engine) {
                Ok(node) => PersistStore::new(Arc::new(node)),
                Err(e) => {
                    tracing::warn!(row = %row_hex(&row), error = %e, "rooms: no node engine; a chunked file's receipts are not signed");
                    self.wake().await;
                    return Ok(row);
                }
            };
            let mut ids = vec![BlobId(sid_bytes)];
            ids.extend(plan.leaves().into_iter().map(BlobId));
            for id in ids {
                let signed = match pstore.own_blob_receipt(&erow, &id, ReceiptState::Here).await {
                    Ok(OwnReceipt::Draft(d)) => pstore.sign_blob_receipt(&d).await,
                    Ok(OwnReceipt::ToHost(_)) => continue,
                    Err(e) => Err(e),
                };
                match signed {
                    Ok(st) => {
                        if let Err(e) = pstore.put(st, None).await {
                            tracing::warn!(row = %row_hex(&row), error = ?e, "rooms: a chunked file's receipt was not put");
                        }
                    }
                    Err(e) => tracing::warn!(row = %row_hex(&row), error = ?e, "rooms: a chunked file's receipt was not signed"),
                }
            }
        }
        self.wake().await;
        Ok(row)
    }

    /// Every chunk of the chunked file `row` held here, in position order,
    /// with its stored bytes; `None` while the manifest or any chunk is not.
    async fn held_chunks(&self, row: &RowId) -> Result<Option<Vec<(ciris_persist::ask::chunks::ChunkAt, Vec<u8>)>>, Refusal> {
        let fail = |e: String| said(503, "files.blob_plane_failed", "File storage isn't available on this device.", e);
        let Some(list) = self.engine.file_chunks(row, 0, 1 << 20).await.map_err(|e| fail(format!("file_chunks: {e}")))? else {
            return Ok(None);
        };
        if list.is_empty() {
            return Ok(None);
        }
        let mut out = Vec::with_capacity(list.len());
        for c in list {
            match self
                .engine
                .file_chunk(row, c.seq)
                .await
                .map_err(|e| fail(format!("chunk {}: {e}", c.seq)))?
            {
                Some(b) => out.push((c, b)),
                None => return Ok(None),
            }
        }
        Ok(Some(out))
    }

    /// How much of the chunked file `row` is here, and how much it has, in
    /// bytes of the file itself. Nothing of it is read. `None` until its list
    /// of pieces is here.
    async fn chunks_here(&self, row: &RowId) -> Option<(u64, u64)> {
        let list = self.engine.file_chunks(row, 0, 1 << 20).await.ok()??;
        let missing: BTreeSet<u64> = self.engine.file_holdings(row).await.ok()??.missing().into_iter().map(|(seq, _)| seq).collect();
        let sum = |held_only: bool| -> u64 {
            list.iter().filter(|c| !held_only || !missing.contains(&c.seq)).map(|c| u64::from(c.plain_len)).sum()
        };
        (!list.is_empty()).then(|| (sum(true), sum(false)))
    }

    /// The plaintext of the chunked file `row` (stream `stream_id`): its
    /// chunks as held, or pulled over edge's blob plane (47.1.0 pulls a
    /// chunked file from every holder), each opened in a private room with
    /// the stream key of the room key the row names, at its slot (its
    /// position, and whether it is the last).
    async fn chunked_file_bytes(&self, room: &RoomView, row: &RowId, stream_id: &str, size: u64) -> Result<Vec<u8>, Refusal> {
        let dir = self.engine.federation_directory();
        let mut got = self.held_chunks(row).await?;
        let mut waits_on: Option<&'static str> = None;
        if got.is_none() {
            if author_withdrew(dir.as_ref(), row).await? {
                return Err(Refusal::new(404, "files.bytes_not_held", format!("file row {} is withdrawn; its bytes are cut", row_hex(row))));
            }
            shaped_link_allows(self.mesh.as_deref(), size)?;
            disk_allows(size)?;
            let (end, parked) = self.pull_blob(room, row).await;
            tracing::info!(row = %row_hex(row), end = ?end, parked = ?parked, "rooms: a chunked file's pull");
            // A wait edge names is passed on; a pull that is still running
            // names none, and the read answers `files.chunks_pending`.
            waits_on = parked;
            got = self.held_chunks(row).await?;
        }
        let Some(chunks) = got else {
            let token = waits_on.unwrap_or("files.chunks_pending");
            return Err(Refusal::new(409, token, format!("the chunks of file row {} are not all here yet ({token})", row_hex(row)))
                .arriving(self.chunks_here(row).await));
        };
        let n = chunks.len();
        let keys: Vec<ciris_persist::ask::chunks::StreamKey> = if room.private {
            let st = first_statement(&self.engine, row)
                .await?
                .ok_or_else(|| Refusal::new(404, "files.not_found", row_hex(row)))?;
            let r = rows::decode_statement(&st).map_err(store)?;
            let body = r.payload.get_text("body").cloned().ok_or_else(|| store("file row has no body"))?;
            let (Some(minter), Some(epoch)) = (text_of(&body, "minter"), body.get_text("epoch").and_then(Value::as_u64)) else {
                return Err(store("a private file row names no minter or epoch"));
            };
            let sid: [u8; 32] = stream_id
                .strip_prefix("file-")
                .and_then(|h| hex::decode(h).ok())
                .and_then(|b| b.try_into().ok())
                .ok_or_else(|| store("a stream id that is not file- and 64 hex"))?;
            let rid = RoomId(room.group.clone());
            let g = self.keys().await?;
            g.k().ensure_loaded(&rid).await.map_err(keys_err)?;
            let handles = g.k().keys_under(&KeyName { room: rid, minter, epoch });
            if handles.is_empty() {
                return Err(Refusal::new(409, "files.key_not_held", row_hex(row)));
            }
            handles
                .iter()
                .filter_map(|h| g.k().stream_dek(h, &sid).ok())
                .map(|d| ciris_persist::ask::chunks::StreamKey { dek: *d.as_bytes(), epoch })
                .collect()
        } else {
            Vec::new()
        };
        let mut out = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
        for (i, (c, stored)) in chunks.into_iter().enumerate() {
            if !room.private {
                out.extend_from_slice(&stored);
                continue;
            }
            let slot = (u32::try_from(i).unwrap_or(u32::MAX), i + 1 == n);
            let plain = keys
                .iter()
                .find_map(|k| ciris_persist::ask::chunks::open_chunk(stream_id, k, c.seq, slot, &stored).ok())
                .ok_or_else(|| Refusal::new(500, "files.chunk_did_not_open", format!("file row {} chunk {}", row_hex(row), c.seq)))?;
            out.extend_from_slice(&plain);
        }
        Ok(out)
    }

    /// [`Self::file_bytes`] for whoever shows many files: what is here comes at
    /// once; what is not is answered after `patience` with a 409, and its fetch
    /// goes on behind the answer. One fetch a file at a time. The reason is the
    /// last one a fetch of it ended with, so that "nobody can be asked for it"
    /// is told from "it is coming".
    pub(crate) async fn file_bytes_soon(&self, room: &RoomView, row: &RowId, patience: std::time::Duration) -> Result<Vec<u8>, Refusal> {
        static FETCHES: std::sync::OnceLock<Mutex<BTreeMap<RowId, (bool, &'static str)>>> = std::sync::OnceLock::new();
        fn fetches() -> std::sync::MutexGuard<'static, BTreeMap<RowId, (bool, &'static str)>> {
            FETCHES.get_or_init(Mutex::default).lock().unwrap_or_else(std::sync::PoisonError::into_inner)
        }
        const PENDING: &str = "files.chunks_pending";
        const KEPT: usize = 512;
        let (under_way, last) = fetches().get(row).copied().unwrap_or((false, PENDING));
        if !under_way {
            {
                let mut f = fetches();
                if f.len() >= KEPT {
                    f.retain(|_, (going, _)| *going);
                }
                f.insert(*row, (true, last));
            }
            let (host, room, id) = (self.clone(), room.clone(), *row);
            let mut fetch = tokio::spawn(async move {
                let got = host.file_bytes(&room, &id).await;
                match &got {
                    Err(r) if r.status == 409 || r.reason == "files.bytes_not_held" => {
                        fetches().insert(id, (false, r.reason));
                    }
                    _ => {
                        fetches().remove(&id);
                    }
                }
                got
            });
            if let Ok(done) = tokio::time::timeout(patience, &mut fetch).await {
                return done.unwrap_or_else(|e| {
                    fetches().remove(row);
                    Err(store(format!("the fetch of a file ended early: {e}")))
                });
            }
        }
        Err(Refusal::new(409, last, format!("file row {} is being fetched ({last})", row_hex(row))).arriving(self.chunks_here(row).await))
    }

    pub async fn file_bytes(&self, room: &RoomView, row: &RowId) -> Result<Vec<u8>, Refusal> {
        use ciris_persist::ask::blobs::{self, FileAddress};
        let dir = self.engine.federation_directory();
        let found = blobs::file_row_of(dir.as_ref(), row)
            .await
            .map_err(|e| said(503, "files.blob_plane_failed", "File storage isn't available on this device.", e))?;
        let Some(f) = found else {
            // persist 62.0.3: a withdrawn small file (bytes in the row) is
            // dropped whole (it loads Absent), so the row's signer can no
            // longer be read; the withdrawal naming it is what remains, and
            // persist drops only under an admitted withdrawal. Its bytes are
            // cut, not missing.
            if author_withdrew(dir.as_ref(), row).await? || erased_by_withdrawal(dir.as_ref(), row).await? {
                return Err(Refusal::new(404, "files.bytes_not_held", format!("file row {} is withdrawn; its bytes are cut", row_hex(row))));
            }
            return Err(Refusal::new(404, "files.not_found", row_hex(row)));
        };
        let sha = match f.address {
            FileAddress::Digest(d) => d,
            FileAddress::Stream(sid) => return self.chunked_file_bytes(room, row, &sid, f.size).await,
        };
        // 0.6 rev 16: a shaped_only node carries no file over the shaped-link
        // ceiling; refused before any pull (a held copy is still read: the
        // check is on the link, so it applies to what would be pulled).
        // persist 62.0.3: a file of at most 16,384 stored bytes carries them
        // IN ITS ROW and has no blob. The row is the copy: a member's node
        // that holds the row holds the bytes, and nothing is pulled. (Read
        // from the blob store only, such a file opened on the node that wrote
        // it and on no other: Client 12-06, a 10,000-byte file.)
        let in_row = f.bytes.clone();
        let held_here = in_row.is_some() || self.engine.blob(&sha).await.ok().flatten().is_some();
        if !held_here {
            shaped_link_allows(self.mesh.as_deref(), f.size)?;
            disk_allows(f.size)?;
        }
        let mut held = match in_row {
            Some(b) => Some(b),
            None => self.engine.blob(&sha)
                .await
                .map_err(|e| said(503, "files.blob_plane_failed", "File storage isn't available on this device.", e))?,
        };
        let mut waits_on: Option<&'static str> = None;
        if held.is_none()
            && (self.engine.cut_withdrawn_file_blob(row, &self.holder_key().await.unwrap_or_default())
                .await
                .map_err(|e| said(503, "files.blob_plane_failed", "File storage isn't available on this device.", e))?
                || author_withdrew(dir.as_ref(), row).await?)
        {
            // Withdrawn or recanted by its author: no pull, the bytes are cut
            // (persist ba3b1580 cuts them when the withdrawal is admitted, so
            // `cut_if_withdrawn` finds nothing left to cut).
            return Err(Refusal::new(404, "files.bytes_not_held", format!("file row {} is withdrawn; its bytes are cut", row_hex(row))));
        }
        if held.is_none() {
            // Not held here: pull it over edge's Blobs plane (edge serves an
            // inline file to a peer in the row's audience, persist's
            // `ask::blobs::may_serve`; edge pulls nothing on its own on the
            // real store, so the read pulls), then read the store again.
            let (end, parked) = self.pull_blob(room, row).await;
            tracing::info!(row = %row_hex(row), end = ?end, parked = ?parked, "rooms: a file's blob pull");
            // A pull still parked when the read stops waiting is a wait: its
            // cause when edge named one (a repeat pull of a parked row joins it
            // and is told nothing new, so the cause is remembered), else only
            // that the bytes are still on their way.
            if parked.is_some() {
                self.parked_on.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(*row, parked);
            }
            let remembered = *self
                .parked_on
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(row)
                .unwrap_or(&None);
            waits_on = parked.or(if end.is_none() { remembered.or(Some("files.chunks_pending")) } else { None });
            if end.is_none() {
                self.note(format!("file {}: the pull did not end in {PULL_WAIT:?} (parked: {parked:?})", row_hex(row)));
            } else {
                self.note(format!("file {}: the pull ended {end:?}", row_hex(row)));
            }
            held = self.engine.blob(&sha)
                .await
                .map_err(|e| said(503, "files.blob_plane_failed", "File storage isn't available on this device.", e))?;
        }
        let blob = held.ok_or_else(|| match waits_on {
            // Edge's waits, as the read's wait reason: a flat token the
            // client shows ("no holder can be asked yet" / "the holder does
            // not have the bytes yet"), never a 500.
            Some(token) => Refusal::new(
                409,
                token,
                format!("the bytes of file row {} are not here yet: the pull waits ({token})", row_hex(row)),
            ),
            None => Refusal::new(
                404,
                "files.bytes_not_held",
                format!("this node holds no blob at sha256:{} for file row {}", hex::encode(sha), row_hex(row)),
            ),
        })?;
        let got: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest(&blob).into();
        if got != sha {
            return Err(Refusal::new(500, "files.digest_mismatch", row_hex(row)));
        }
        if !room.private {
            return Ok(blob);
        }
        let st = first_statement(&self.engine, row)
            .await?
            .ok_or_else(|| Refusal::new(404, "files.not_found", row_hex(row)))?;
        let r = rows::decode_statement(&st).map_err(store)?;
        let body = r.payload.get_text("body").cloned().ok_or_else(|| store("file row has no body"))?;
        let (Some(minter), Some(epoch)) = (text_of(&body, "minter"), body.get_text("epoch").and_then(Value::as_u64)) else {
            return Err(store("a private file row names no minter or epoch"));
        };
        let author = r.author.clone().unwrap_or_default();
        let rid = RoomId(room.group.clone());
        let aad = chat_aad(&rid, &author, &minter, epoch, &r.family);
        let opened = {
            let g = self.keys().await?;
            g.k().ensure_loaded(&rid).await.map_err(keys_err)?;
            let name = KeyName { room: rid, minter, epoch };
            g.k().open_loaded(&name, &author, &r.kid, &blob, &aad).await.map_err(keys_err)?
        };
        match opened {
            OpenOutcome::Plain { bytes, .. } => match cde::decode(&bytes) {
                Ok(Value::Bytes(b)) => Ok(b),
                _ => Err(store("a private file's blob did not open to bytes")),
            },
            OpenOutcome::Wait => Err(Refusal::new(409, "files.key_not_held", row_hex(row))),
        }
    }
}

impl RoomsHost {
    /// Pull a file row's blob over edge's Blobs plane and wait (at most
    /// [`PULL_WAIT`]) for the pull to end. `None`: no mesh, no Files plane,
    /// the pull could not start, or it did not end in time (a parked pull
    /// waits on a holder; it is not an end).
    ///
    /// The second member is the wait the pull was last parked on, when it
    /// is one of edge's two file waits ([`file_wait_token`]).
    async fn pull_blob(
        &self,
        room: &RoomView,
        row: &RowId,
    ) -> (Option<ciris_edge::mesh::wire::blob::PullEnd>, Option<&'static str>) {
        use ciris_edge::blob::pull::PullEvent;
        let Some(m) = self.mesh() else { return (None, None) };
        let blobs = {
            let g = m.handle().await;
            match g.as_ref().and_then(|h| h.blobs()) {
                Some(b) => b,
                None => return (None, None),
            }
        };
        let rref = seats::group_id32(&room.group).map(ciris_edge::blob::RoomRef);
        let mut pull = match blobs.pull(ciris_edge::store_port::RowId(row.0), rref).await {
            Ok(p) => p,
            Err(e) => {
                tracing::info!(row = %row_hex(row), error = %e, "rooms: a blob pull did not start");
                return (None, None);
            }
        };
        let parked: Arc<Mutex<Option<&'static str>>> = Arc::new(Mutex::new(None));
        let watcher = pull.events().map(|mut ev| {
            let parked = Arc::clone(&parked);
            tokio::spawn(async move {
                while let Some(e) = ev.recv().await {
                    let mut g = parked.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                    match e {
                        PullEvent::Parked(c) => *g = file_wait_token(&c),
                        PullEvent::Resumed => *g = None,
                        _ => {}
                    }
                }
            })
        });
        let end = tokio::time::timeout(PULL_WAIT, pull.done()).await.ok();
        if let Some(w) = watcher {
            w.abort();
        }
        let wait = *parked.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        (end, wait)
    }
}

/// Edge's file waits, by their own tokens: no holder can be asked
/// (`blob_no_candidate_holder`, also a pull parked with no holder), the
/// holder in the audience does not hold the bytes (`blob_not_held`), or a row
/// the pull needs is held on a key (`waits_on_key_covering_record`,
/// `waits_on_key_proof`, edge 80bab6d9).
fn file_wait_token(c: &ciris_edge::blob::pull::ParkCause) -> Option<&'static str> {
    use ciris_edge::blob::pull::ParkCause;
    use ciris_edge::store_port::WaitKind;
    match c {
        ParkCause::NoHolder => Some(ciris_edge::mesh::wire::blob::NO_CANDIDATE),
        ParkCause::Waiting(WaitKind::Other(t)) if &**t == ciris_edge::mesh::wire::blob::NO_CANDIDATE => {
            Some(ciris_edge::mesh::wire::blob::NO_CANDIDATE)
        }
        ParkCause::Waiting(WaitKind::Other(t)) if &**t == ciris_edge::store_port::MAY_SERVE_NOT_HELD => {
            Some(ciris_edge::store_port::MAY_SERVE_NOT_HELD)
        }
        // Edge 80bab6d9: a statement held on a key names which key wait.
        ParkCause::Waiting(WaitKind::Other(t)) if &**t == ciris_edge::store_port::persist::KEY_WAIT_COVERING_RECORD => {
            Some(ciris_edge::store_port::persist::KEY_WAIT_COVERING_RECORD)
        }
        ParkCause::Waiting(WaitKind::Other(t)) if &**t == ciris_edge::store_port::persist::KEY_WAIT_PROOF => {
            Some(ciris_edge::store_port::persist::KEY_WAIT_PROOF)
        }
        _ => None,
    }
}

/// How long a file read waits on a blob pull.
pub const PULL_WAIT: std::time::Duration = std::time::Duration::from_secs(20);

/// The largest blob kept inline (CC 2.6.1.3: an envelope at exactly 1 MiB
/// is inline). Past it a file is chunked (`stream_id`), which persist 62.0
/// names but does not serve.
pub const MAX_INLINE_BLOB_BYTES: usize = 1024 * 1024;

/// A file whose plaintext is larger than this is written chunked: one blob
/// stays under [`MAX_INLINE_BLOB_BYTES`] once sealed (the seal adds a few
/// hundred bytes; 64 KiB keeps any envelope clear of it).
pub const CHUNKED_FROM_BYTES: usize = MAX_INLINE_BLOB_BYTES - 64 * 1024;

/// A chunked file: not served in persist 62.0.
fn chunked_not_served(len: usize) -> Refusal {
    Refusal::new(
        413,
        "files_chunked_not_served",
        // The person-facing sentence; the size and the reason go to the log.
        {
            tracing::info!(len, ceiling = MAX_INLINE_BLOB_BYTES, "files: a chunked file is not served until persist 62.0.3 (#896)");
            "Files larger than 1 MB can't be sent yet.".to_owned()
        },
    )
}

/// The token edge's room keys refuse with.
fn keys_err(e: RoomsError) -> Refusal {
    match e {
        RoomsError::EpochClosed => Refusal::new(409, "chat.epoch_closed", e.to_string()),
        RoomsError::NoWrapTarget => Refusal::new(409, "write_author_has_no_wrap_target", e.to_string()),
        other => said(503, "chat.room_keys_unavailable", "This device has no room keys right now.", other),
    }
}

fn not_a_member(group: &str) -> Refusal {
    Refusal::new(
        404,
        "community.not_found",
        format!("no room {group:?} that you are a member of on this node"),
    )
}

/// A row's first held statement.
/// Whether the file row's AUTHOR withdrew or recanted it: a held `withdraws`
/// or `recants` naming `row` as its target, signed by the row's signer (the
/// rule persist's private `ask::blobs::withdrawn` applies before it cuts).
async fn author_withdrew<D>(dir: &D, row: &RowId) -> Result<bool, Refusal>
where
    D: ciris_persist::federation::FederationDirectory + ?Sized,
{
    let rows::Loaded::Row(target) = rows::load_row(dir, row).await.map_err(store)? else {
        return Ok(false);
    };
    for id in dir.edition2_rows_naming(row, "target").await.map_err(store)? {
        if let rows::Loaded::Row(r) = rows::load_row(dir, &id).await.map_err(store)? {
            if matches!(r.row_type.as_str(), "withdraws" | "recants") && r.signer == target.signer {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// A row persist no longer holds that a held `withdraws` row still names as
/// its target. persist 62.0.3 drops a small file's row whole (its bytes ride
/// in the row, `ask::blobs::cut_if_withdrawn`) only under a `withdraws` the
/// kernel admits (the target's own person, or a subject the target names);
/// a `recants` drops nothing. No tombstone is written for it yet (62.0.4
/// adds one, read by `Engine::erased_row`).
async fn erased_by_withdrawal<D>(dir: &D, row: &RowId) -> Result<bool, Refusal>
where
    D: ciris_persist::federation::FederationDirectory + ?Sized,
{
    if !matches!(rows::load_row(dir, row).await.map_err(store)?, rows::Loaded::Absent) {
        return Ok(false);
    }
    for id in dir.edition2_rows_naming(row, "target").await.map_err(store)? {
        if let rows::Loaded::Row(r) = rows::load_row(dir, &id).await.map_err(store)? {
            if r.row_type == "withdraws" {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// A removal or a resignation row's (room, member): the family is
/// `membership:.stage` for every stage, so the dimension names it.
fn membership_end(r: &ciris_persist::federation::edition2::door::AdmittedRow) -> Option<(String, String)> {
    let dim = text_of(&r.payload, "dimension")?;
    if dim != REMOVAL_DIMENSION && dim != RESIGNATION_DIMENSION {
        return None;
    }
    Some((text_of(&r.payload, "group")?, text_of(&r.payload, "member")?))
}

async fn first_statement(engine: &Engine, id: &RowId) -> Result<Option<Vec<u8>>, Refusal> {
    let dir = engine.federation_directory();
    Ok(dir.edition2_voices(id).await.map_err(store)?.into_iter().next())
}

/// A room as the seat lane reads it.
#[derive(Debug, Clone)]
pub struct RoomView {
    /// The group id.
    pub group: String,
    /// The founding row.
    pub founding: RowId,
    /// The founding's name.
    pub name: Option<String>,
    /// `membership: private`.
    pub private: bool,
    /// The founders.
    pub founders: Vec<String>,
    /// The counting rule.
    pub consensus_protocol: Option<String>,
    /// `Seats::roster`: persons (public) or room keys (private).
    pub roster: Vec<String>,
    /// `founded_at`, ms.
    pub founded_at_ms: u64,
    /// The first version's own `asserted_at`, ms.
    pub asserted_at_ms: u64,
    /// The first version states `cohort_subkind: pair` (CC 3.2). A room of two
    /// founded before 0.7.8 does not, and never will.
    pub of_two: bool,
    /// The founding's duty holders.
    pub duty_holders: BTreeMap<String, Vec<String>>,
}

/// What a send made.
#[derive(Debug)]
pub struct Sent {
    /// The row.
    pub id: RowId,
    /// Wrap-set keys the new epoch key could not be wrapped to.
    pub excluded: Vec<String>,
}

struct Held {
    row: ciris_persist::federation::edition2::door::AdmittedRow,
}

/// One device's room key in a private room.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SeatedDevice {
    /// The voice it speaks for.
    pub(crate) voice: String,
    /// The key.
    pub(crate) key: String,
    /// Its X-Wing public key.
    pub(crate) kem: Vec<u8>,
}

/// One `chat:call:v1` row as this node reads it.
#[derive(Debug, Clone)]
pub struct CallRow {
    /// The row id, hex.
    pub row: String,
    /// The opener's key (a voice in a private room).
    pub author: String,
    /// The key that signed the row: the opener's device in the room.
    pub key: String,
    /// When it was asserted, ms.
    pub at_ms: u64,
    /// The sealed map's `call_id`, when this node opened it.
    pub call_id: Option<[u8; 32]>,
    /// The sealed map's `video`.
    pub video: bool,
    /// The sealed map's `alert` (absent or unknown reads `open`).
    pub alert: Option<String>,
    /// A `withdraws` by its author: stop ringing (never "the call ended").
    pub withdrawn: bool,
}

/// A pending widening or removal as a member sees it (rev 14).
#[derive(Debug, Clone, serde::Serialize)]
pub struct PendingChange {
    /// The row id, hex.
    pub row: String,
    /// `widening` or `removal`.
    pub leaf: String,
    /// The key it seats or removes.
    pub member: Option<String>,
    /// The keys whose statements are held on it.
    pub voices: Vec<String>,
    /// This person's key in the room is among them.
    pub voiced: bool,
    /// This person's key may add its voice (not yet voiced, not the subject).
    pub may_voice: bool,
}

/// What a further voice did (rev 14).
#[derive(Debug, Clone, serde::Serialize)]
pub struct Voiced {
    /// The row id, hex.
    pub row: String,
    /// `widening` or `removal`.
    pub leaf: String,
    /// The change concluded on this voice.
    pub concluded: bool,
    /// The voices held while it is still pending (empty once concluded).
    pub voices: Vec<String>,
}

/// One entry of a room's transcript.
#[derive(Debug, Clone)]
pub struct Message {
    /// The head of the edit chain (what is shown).
    pub id: RowId,
    /// The first row of the chain.
    pub original: RowId,
    /// The row this head revises, if it is an edit.
    pub edits: Option<RowId>,
    /// The author (person or room key).
    pub author: String,
    /// The viewer's own.
    pub mine: bool,
    /// `asserted_at`, ms.
    pub asserted_at_ms: u64,
    /// The row this one answers.
    pub answers: Option<RowId>,
    /// `chat:message:v1` or `file:v1`.
    pub dimension: String,
    /// `live`, `withdrawn`, `recanted`.
    pub status: &'static str,
    /// The retraction row, when not live.
    pub status_row: Option<RowId>,
    /// The opened inner map (private) or the clear body (public).
    pub inner: Option<Value>,
    /// Why the body did not open.
    pub unopened: Option<&'static str>,
    /// The clear body of a public row.
    pub clear: Option<Value>,
}

/// The inner map of a text message.
#[must_use]
pub fn text_inner(text: &str) -> Value {
    map(vec![("t", t("text")), ("text", t(text))])
}

/// The inner map of a reaction.
#[must_use]
pub fn reaction_inner(emoji: &str) -> Value {
    map(vec![("t", t("reaction")), ("emoji", t(emoji))])
}

/// The inner map of a small inline file in a chat message.
#[must_use]
pub fn file_inner(name: &str, mime: &str, data: &[u8], text: &str) -> Value {
    let mut m = vec![
        ("t", t("file")),
        ("name", t(name)),
        ("mime", t(mime)),
        ("size", Value::Uint(data.len() as u64)),
        (
            "sha256",
            t(&hex::encode(<sha2::Sha256 as sha2::Digest>::digest(data))),
        ),
        ("data", Value::Bytes(data.to_vec())),
    ];
    // The words sent with the file (CIRISServer#922: they were dropped).
    if !text.is_empty() {
        m.push(("text", t(text)));
    }
    map(m)
}

/// Hex of a row id.
#[must_use]
pub fn hex_of(r: &RowId) -> String {
    row_hex(r)
}

/// A read hold on the mesh, through which the room-key store is reached.
struct KeysGuard(tokio::sync::OwnedRwLockReadGuard<Option<ciris_edge::mesh::MeshHandle>>);

impl KeysGuard {
    fn k(&self) -> &Rooms {
        self.0
            .as_ref()
            .and_then(|h| h.rooms())
            .map(|r| r.store())
            .expect("checked at KeysGuard construction")
    }
}

/// 0.6 rev 17: the shaper's own refusal for a blob frame on a shaped link
/// (edge `mesh::wire::shaper::TOKEN_NEVER_SHAPED`,
/// `mesh_wire_shape_never_shaped`), answered 409 on a shaped_only node. The
/// shaped tier carries rows only.
pub const SHAPED_BLOB_FRAME_REFUSED: &str = ciris_edge::mesh::wire::shaper::TOKEN_NEVER_SHAPED;

/// 0.6 rev 16: the shaped tier's whole-file bound (Eric, 2026-12-01; edge
/// 47.0.1 uses it; edge 47.0.0's own `MAX_SHAPED_FILE_BYTES` says 64 KiB). A
/// file over it never travels a shaped link: edge's `mesh_shape_file_too_large`.
pub const SHAPED_TIER_FILE_BOUND: u64 = 16 * 1024;

/// A file that would go into the reserve a full disk needs is refused before
/// anything is written or pulled (CIRISServer#1025).
fn disk_allows(size: u64) -> Result<(), Refusal> {
    if crate::disk_watch::room_for(size) {
        return Ok(());
    }
    tracing::warn!(size, "files: refused, the disk has no room for it");
    Err(Refusal::new(
        507,
        "files.disk_full",
        "This device is almost out of storage space, so it can't keep this file. Free up some space and try again.",
    ))
}

/// 0.6 rev 16: a shaped_only node's file upload or pull (of bytes not held
/// here) ends by name before anything is sent: over
/// [`SHAPED_TIER_FILE_BOUND`] by edge's token `mesh_shape_file_too_large`
/// (413), otherwise, while
/// `setup_options::FILES_MAX_BYTES_SHAPED_ONLY` is 0 (no in-row file member in
/// persist yet), by [`SHAPED_BLOB_FRAME_REFUSED`] (409). Any other position
/// passes.
fn shaped_link_allows(mesh: Option<&crate::mesh_runtime::MeshRuntime>, size: u64) -> Result<(), Refusal> {
    let shaped_only = mesh
        .and_then(crate::mesh_runtime::MeshRuntime::shaping)
        .is_some_and(|p| p.shaped_only);
    if !shaped_only {
        return Ok(());
    }
    if size > SHAPED_TIER_FILE_BOUND {
        return Err(Refusal::new(
            413,
            ciris_edge::mesh::shape::book::TOKEN_FILE_TOO_LARGE,
            // 0.6 rev 17: true before and after in-row files land (no file
            // crosses a shaped link in 0.6.0); the client mirrors it into en.json.
            format!("Shaped links don't carry files of this size ({size} bytes)."),
        ));
    }
    let delivered = crate::setup_options::FILES_MAX_BYTES_SHAPED_ONLY.unwrap_or(u64::MAX);
    if size > delivered {
        return Err(Refusal::new(
            409,
            SHAPED_BLOB_FRAME_REFUSED,
            format!("At this node's privacy level, files aren't carried yet ({size} bytes)."),
        ));
    }
    Ok(())
}



/// A row id from its 32 bytes (edge names rows by the same bytes).
#[must_use]
pub fn row_id(b: [u8; 32]) -> RowId {
    RowId(b)
}
