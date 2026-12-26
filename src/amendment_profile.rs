//! 0.6 rev 15: **an agent's amendment profile**, the kernel's answer
//! (`ciris_kernel::amendment::profile`, kernel 0.6.2, reached through
//! persist's re-export `ciris_persist::present::k5`).
//!
//! The server maps each held row to the kernel's `AmendmentRow` accessors (the
//! wire map, kernel `WIRE_MAP.md` "identity_amendment"), hands the kernel the
//! agent's `identity_amendment:v1` rows and the `deferral:response` rows they
//! cite, and returns the kernel's answer as JSON. It decides nothing itself.
//!
//! **The profile digest** (`profile_sha256`) is SHA-256 over the deterministic
//! encoding of `["CEG-profile/2", d0, ..., dn]` (CC 2.7.11, Constitution
//! `part_2_the_grammar.md` "Profile"). "Deterministic encoding" is CBOR's
//! (CDE, RFC 8949 §4.2.1; CC 2.6.1.2), and each `di` is a `hash-digest`,
//! written `[-16, digest]` (the Constitution's known answers:
//! `formal/admission/digest_vectors.py` / `digest_vectors.json`, "profile",
//! at CIRISConstitution 233d1981). Verify's `cde::ceg_digest` computes it.
//! An empty chain has no digest (`null`): the agent runs its shipped template
//! alone (the Constitution's reference returns `None` for no links).
//!
//! **The seat reading.** The kernel reads a response's attester at the head
//! the response names (`refs.head`) through `seat::deferral_seat_at`, which
//! needs persist's concluded seat set (`Concluded<PRow>`, the seat law and the
//! cut). Persist 62.0.2 keeps that construction private (`ask::seats`
//! `present_for` / `with_concluded` / `law`), so the server cannot call
//! `deferral_seat_at`. PERSIST-PENDING(deferral-seat-at): until persist
//! exposes it, [`HeldSeats`] answers the narrower reading the public API
//! gives: the head must be a held, concluded row (else the amendment waits on
//! it), and the attester is `Conferrer` when it is the agent's one owner
//! (`ask::seats::owner_reading`, the same `Seats::owner` the kernel's
//! `deferral_seat` starts from, read over the held set, not the head's past);
//! every other attester is `Unseated`. The unscoped, handed and domain seats
//! are not read.

use std::collections::{BTreeMap, BTreeSet};

use ciris_persist::ask::rows;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::present::k5::amendment::{self as am, Answer, Kind, State};
use ciris_persist::present::k5::seat::DeferralSeat;
use ciris_persist::Engine;
use ciris_verify_core::cde::{self, Value as Cbor};
use serde_json::{json, Value};

/// A row id / digest.
pub type Id = [u8; 32];

/// One held row as the kernel's `AmendmentRow` reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ARow {
    pub id: Id,
    pub kind: Kind,
    /// Whose word the row is: the agent or the person the signing key speaks
    /// for ([`held`]); from the statement alone, the key's own identity
    /// reference (`kid`).
    pub signer: String,
    /// CWT `sub`.
    pub subject: Option<String>,
    /// `amendment_digest`.
    pub digest: Option<Id>,
    /// On an amendment: the one response it cites (`refs.also.cites`).
    pub authorized_by: Option<Id>,
    /// On an amendment: `refs.prev`.
    pub prev: Option<Id>,
    /// On a response: `deferral:response:approved:v1`.
    pub approved: bool,
    /// On a response: `refs.head`.
    pub head: Option<Id>,
}

impl am::AmendmentRow for ARow {
    type Id = Id;
    type Key = String;
    type Digest = Id;
    fn id(&self) -> &Id {
        &self.id
    }
    fn kind(&self) -> Kind {
        self.kind
    }
    fn signer(&self) -> &String {
        &self.signer
    }
    fn subject(&self) -> Option<&String> {
        self.subject.as_ref()
    }
    fn digest(&self) -> Option<&Id> {
        self.digest.as_ref()
    }
    fn authorized_by(&self) -> Option<&Id> {
        self.authorized_by.as_ref()
    }
    fn prev(&self) -> Option<&Id> {
        self.prev.as_ref()
    }
    fn approved(&self) -> bool {
        self.approved
    }
    fn head(&self) -> Option<&Id> {
        self.head.as_ref()
    }
}

/// A `hash-digest` (`[-16, bytes]`), or a `row-ref` wrapping one, as 32 bytes.
fn digest_of(v: Option<&Cbor>) -> Option<Id> {
    match v?.as_array()? {
        [_, inner] if inner.as_array().is_some() => digest_of(Some(inner)),
        [_, b] => b.as_bytes().and_then(|b| <[u8; 32]>::try_from(b).ok()),
        _ => None,
    }
}

/// A held statement as the kernel reads it (kernel `WIRE_MAP.md`,
/// identity_amendment: `id`, `signer` = `kid`, `kind` by family/dimension,
/// `subject` = `sub`, `digest` = `amendment_digest`, `authorized_by` = the one
/// `refs.also.cites`, `prev` = `refs.prev`, `approved`, `head` = `refs.head`).
#[must_use]
pub fn row_of_statement(bytes: &[u8]) -> Option<ARow> {
    let r = rows::decode_statement(bytes).ok()?;
    let p = &r.payload;
    let dim = p
        .get_text(ciris_persist::federation::envelope::paths::DIMENSION)
        .and_then(Cbor::as_text)
        .unwrap_or_default();
    let kind = match dim {
        crate::agent_deferral::IDENTITY_AMENDMENT => Kind::Amendment,
        crate::agent_deferral::DEFERRAL_APPROVED | crate::agent_deferral::DEFERRAL_REJECTED => Kind::Response,
        _ => Kind::Other,
    };
    let refs = p.get_text("refs");
    let cites: Vec<Id> = refs
        .and_then(|x| x.get_text("also"))
        .and_then(|x| x.get_text("cites"))
        .and_then(Cbor::as_array)
        .map(|a| a.iter().filter_map(|c| digest_of(Some(c))).collect())
        .unwrap_or_default();
    Some(ARow {
        id: r.row_id.0,
        kind,
        signer: ciris_verify_core::edition2::identity_ref(&r.kid),
        subject: Some(r.sub.clone()),
        digest: digest_of(p.get_text("amendment_digest")),
        // Exactly one cite: more than one names no single response (fail closed).
        authorized_by: (cites.len() == 1).then(|| cites[0]),
        prev: digest_of(refs.and_then(|x| x.get_text("prev"))),
        approved: dim == crate::agent_deferral::DEFERRAL_APPROVED,
        head: digest_of(refs.and_then(|x| x.get_text("head"))),
    })
}

/// `SHA-256(CDE(["CEG-profile/2", [-16, d0], ..., [-16, dn]]))`, lowercase
/// hex; `None` for an empty chain.
#[must_use]
pub fn profile_sha256(digests: &[Id]) -> Option<String> {
    if digests.is_empty() {
        return None;
    }
    let members: Vec<Cbor> = digests.iter().map(cde::digest_value).collect();
    Some(hex::encode(cde::ceg_digest(am::PROFILE_TAG, &members)))
}

/// The kernel's seat reading as a precomputed table: `(head, attester)` →
/// the seat, or the row the reading waits on. A pair not in the table waits
/// on the head.
#[derive(Clone, Debug, Default)]
pub struct HeldSeats(pub BTreeMap<(Id, String), Result<DeferralSeat, Id>>);

impl HeldSeats {
    fn seat(&self, head: &Id, attester: &String) -> Result<DeferralSeat, Id> {
        self.0
            .get(&(*head, attester.clone()))
            .cloned()
            .unwrap_or(Err(*head))
    }
}

fn hex_id(i: &Id) -> String {
    hex::encode(i)
}

/// The kernel's profile of `agent` over `rows`, as the JSON the agent reads:
/// `{state, undecided_on, chain, digests, profile_sha256, rows}`.
#[must_use]
pub fn profile_json(rows: &[ARow], agent: &str, seats: &HeldSeats) -> Value {
    let refs: Vec<&ARow> = rows.iter().collect();
    let reading = |h: &Id, k: &String, _d: Option<&str>| seats.seat(h, k);
    let p = am::profile(&refs, &agent.to_owned(), &reading);
    let undecided_on = match &p.state {
        State::Undecided(i) => Some(hex_id(i)),
        _ => None,
    };
    let mut out = serde_json::Map::new();
    for (id, a) in &p.rows {
        let (reason, waits_on) = match a {
            Answer::Refused(w) => (Some(w.as_str()), None),
            Answer::Waits(i) => (None, Some(hex_id(i))),
            Answer::Counted | Answer::Detached => (None, None),
        };
        out.insert(hex_id(id), json!({"answer": a.as_str(), "reason": reason, "waits_on": waits_on}));
    }
    json!({
        "state": p.state.as_str(),
        "undecided_on": undecided_on,
        "chain": p.chain.iter().map(hex_id).collect::<Vec<_>>(),
        "digests": p.digests.iter().map(hex_id).collect::<Vec<_>>(),
        "profile_sha256": profile_sha256(&p.digests),
        "rows": out,
    })
}

/// Why a profile was not read.
#[derive(Debug)]
pub struct ProfileError(pub String);

impl std::fmt::Display for ProfileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ProfileError {}

/// The held row `id`, and whether this node can say yet whose word it is. An
/// agent signs with the key of the place it runs in ([`crate::agent_places`]),
/// its owner with the key of the device they are on: `signer` is the agent or
/// the person. A key that speaks for nobody, or not known to, is taken by its
/// own name.
async fn held(engine: &Engine, id: &RowId) -> Result<Option<(ARow, bool)>, ProfileError> {
    use ciris_persist::ask::seats::AskError;
    let dir = engine.federation_directory();
    let voices = dir
        .edition2_voices(id)
        .await
        .map_err(|e| ProfileError(format!("edition2_voices({}): {e}", hex::encode(id.0))))?;
    let Some(mut row) = voices.first().and_then(|st| row_of_statement(st)) else {
        return Ok(None);
    };
    match ciris_persist::ask::party::speaker_of(dir.as_ref(), id).await {
        Ok(party) => {
            row.signer = party.unwrap_or(row.signer);
            Ok(Some((row, true)))
        }
        Err(AskError::Waiting { .. }) => Ok(Some((row, false))),
        Err(e) => Err(ProfileError(format!("speaker_of({}): {e}", hex::encode(id.0)))),
    }
}

/// **The profile of `agent`** (an identity reference) over the rows this node
/// holds: the agent's `identity_amendment:v1` rows, every
/// `deferral:response` row about the agent, and each row an amendment cites.
/// The seat at each response's head is [`HeldSeats`]' narrower reading (the
/// module docs, PERSIST-PENDING(deferral-seat-at)).
///
/// # Errors
/// A directory read.
pub async fn amendment_profile(engine: &Engine, agent: &str) -> Result<Value, ProfileError> {
    let dir = engine.federation_directory();
    let d = ciris_persist::ask::reads::deferrals_of(dir.as_ref(), agent)
        .await
        .map_err(|e| ProfileError(format!("deferrals_of({agent}): {e}")))?;
    let mut by: BTreeMap<Id, ARow> = BTreeMap::new();
    let mut unplaced: BTreeSet<Id> = BTreeSet::new();
    let mut ids: Vec<RowId> = d.amendments.into_iter().chain(d.responses).collect();
    while let Some(id) = ids.pop() {
        if by.contains_key(&id.0) {
            continue;
        }
        let Some((r, placed)) = held(engine, &id).await? else { continue };
        if r.kind == Kind::Amendment {
            // The kernel leaves who signed an amendment to the door, and the door
            // takes anybody's about anybody: only the agent's are its own. One
            // whose key is not known to be the agent's (yet) is not its word:
            // the store holds those too, and lists them with the rest.
            if !placed || r.signer != agent {
                continue;
            }
            ids.extend(r.authorized_by.map(RowId));
        }
        if !placed {
            unplaced.insert(r.id);
        }
        by.insert(r.id, r);
    }
    // The seat at each response's head (narrower than deferral_seat_at; see the module docs).
    let mut seats = HeldSeats::default();
    let owner = crate::auth::ownership::node_owner(engine, agent).await.unwrap_or(None);
    for r in by.values().filter(|r| r.kind == Kind::Response) {
        let Some(h) = r.head else { continue };
        let concluded = ciris_persist::ask::seats::row_concluded(dir.as_ref(), &RowId(h))
            .await
            .unwrap_or(false);
        let seat = if !concluded || unplaced.contains(&r.id) {
            Err(h)
        } else if owner.as_deref() == Some(r.signer.as_str()) {
            Ok(DeferralSeat::Conferrer)
        } else {
            Ok(DeferralSeat::Unseated)
        };
        seats.0.insert((h, r.signer.clone()), seat);
    }
    let rows: Vec<ARow> = by.into_values().collect();
    Ok(profile_json(&rows, agent, &seats))
}
