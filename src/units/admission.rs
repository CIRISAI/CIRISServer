//! **Code this build does not hold, and who let it run here** (CC 2.7.11).
//!
//! A skill the agent imported, or an adapter its owner wrote, is code from
//! outside. It runs while a person's row admits its exact bytes
//! (`admission:unit`), a day at most, and it may do what that row names. This
//! module writes the row with the OWNER's key, has it registered, and reads it
//! back for whoever runs such code: the agent asks before it loads any, and
//! again before each call of one.
//!
//! A row alone admits nothing. "A host MUST NOT run admitted code until it holds
//! a receipt for a statement of the `admission:unit` row from a Transparency
//! Service the host trusts": what was let in on one device alone, where nobody
//! else could ever see it, is what that closes. Anyone may run such a service.
//! This node keeps a log of its own ([`Log`]). Whether its owner trusts that one
//! is their own act, and is never taken for granted here.
//!
//! What stands on one device of an owner stands on all of them: the rows, the
//! receipts and the trust in a log go to their other devices as anything at
//! `self` does.
//!
//! **Not done here:** to count a row of several persons, and to follow the
//! owner's trust to another person (the `admission` walk, CC 4.4.3.34). Persist
//! has neither since its version 62. Such a row admits nothing on this device. A
//! service somebody else runs is read where the owner trusts it, and nothing here
//! sends it a row to register.

use std::cmp::Reverse;
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{anyhow, Result};
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::Response;
use axum::routing::{delete, get};
use axum::{Json, Router};
use ciris_persist::ask::accord_root::{live_acceptances, LiveAcceptance};
use ciris_persist::ask::admit::{identity_types_of, key_directory_over};
use ciris_persist::ask::produce::{accept_root_withdraw, claim_withdraw, Pen};
use ciris_persist::ask::reads::KeyState;
use ciris_persist::ask::route_read::{key_state_of, RouteReadError};
use ciris_persist::ask::rows::{decode_statement, load_row, rows_about_in_family, rows_by_family, Loaded};
use ciris_persist::ask::withdrawals::withdrawn_held;
use ciris_persist::federation::edition2::emit::{draft_row, family_of_dimension, Draft};
use ciris_persist::federation::edition2::ingest::StatementOutcome;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::payloads::{
    ADMISSION_CAPABILITIES, ADMISSION_UNIT_FAMILY, ADMISSION_UNIT_SUB_PREFIX, UNIT_LEASE_MAX_MS,
};
use ciris_persist::federation::edition2::receipts::{
    parse_cose_key, read_receipt, receipt_rule, receipts_of, statement_id_of, with_receipts, AdmissionReceipt, ServiceKey,
    TrustedService, SERVICE_KEY_MEMBER, TRANSPARENCY_CLASS,
};
use ciris_persist::federation::FederationDirectory;
use ciris_persist::prelude::Engine;
use ciris_persist::present::PRow;
use ciris_units::{Refusal, Whose};
use ciris_verify_core::cde::{self, digest_value, Value};
use ciris_verify_core::edition2::keys::{KeyRecordDirectory, KEY_RECORD_FAMILY};
use ciris_verify_core::edition2::receipt::receipt_header;
use ciris_verify_core::edition2::{identity_ref, Digest32};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::log::{Log, NotRegistered};
use super::routes::{answer, owner, refused, unread};
use crate::graph_config::{node_pen, plane_engine};
use crate::owner_gate::{this_node_key, OwnerCaller};
use crate::owner_signer_capsule::{for_owned_node_in, CapsuleRefusal};
use crate::rooms::{now_ms, Writer};

const ADMITS: &str = "admission:unit:v1";
const ACCEPTS: &str = "trust:accepts:v1";
/// A row whose time was over this long ago is not read any more.
const READ_FOR_MS: u64 = 30 * UNIT_LEASE_MAX_MS;

/// The reasons of a refusal of this module.
const NO_LOG_TRUSTED: &str = "units.no_log_trusted";
const LOG_NOT_WHOLE: &str = "units.log_not_whole";
const OWNER_KEY_ELSEWHERE: &str = "units.owner_key_elsewhere";
const ROW_NOT_KEPT: &str = "units.row_not_kept";
const ROWS_UNREADABLE: &str = "units.rows_unreadable";
pub(super) const NO_SUCH_ROW: &str = "units.no_such_row";

// ─── What is read ───────────────────────────────────────────────────────────

/// What a row does on this device now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
enum Stands {
    /// The unit may run.
    Admits,
    /// Its time has not come.
    NotYet,
    /// Its time is over.
    Ended,
    Withdrawn,
    /// It would admit the unit, and something is missing: a receipt (`none`,
    /// `unverifiable`, `untrusted_service`), a row that would say whether it was
    /// withdrawn (`withdrawal`), or its signer's key in force (`author_key`).
    Waits { waits_for: &'static str },
    /// Somebody else signed it, or several did. It admits nothing here.
    NotTheOwners,
}

/// One row that admits a unit, or would.
#[derive(Debug, Serialize)]
struct Admission {
    row_id: String,
    /// The unit: `canonical:sha256:` and the digest of what is loaded.
    unit: String,
    /// Who signed it. A row of several persons has no author.
    #[serde(skip_serializing_if = "Option::is_none")]
    author: Option<String>,
    capabilities: Vec<String>,
    from_ms: u64,
    until_ms: u64,
    #[serde(flatten)]
    stands: Stands,
}

/// A log the owner trusts: the edge that says so, and the log's key.
struct Trusted {
    edge: LiveAcceptance,
    log: TrustedService,
}

/// The logs `owner` trusts: their own edges, one hop (CC 2.7.11).
async fn trusted(dir: &dyn FederationDirectory, owner: &str) -> Result<Vec<Trusted>> {
    Ok(live_acceptances(dir, owner).await?.into_iter().filter_map(log_of).collect())
}

/// The log an edge of the owner trusts, if it is about one.
fn log_of(edge: LiveAcceptance) -> Option<Trusted> {
    let says = decode_statement(&edge.statement).ok()?.payload;
    let classes = says.get_text("trust_classes")?.as_array()?;
    classes.iter().find(|c| c.as_text() == Some(TRANSPARENCY_CLASS))?;
    let key = match says.get_text(SERVICE_KEY_MEMBER)? {
        Value::Text(_) => ServiceKey::Ceg,
        key => ServiceKey::Cose(parse_cose_key(&cde::encode(key))?),
    };
    let service = edge.root.clone();
    Some(Trusted { edge, log: TrustedService { service, key } })
}

/// Each row that admits `unit`, or any where none is named, newest first.
async fn read(engine: &Engine, unit: Option<&str>) -> Result<Vec<Admission>> {
    let node = this_node_key(engine).await.map_err(|e| anyhow!("this node's key: {e}"))?;
    let owner = crate::auth::ownership::node_owner(engine, &node).await.map_err(|e| anyhow!("this node's owner: {e}"))?;
    let dir = engine.federation_directory();
    let dir = dir.as_ref();
    let logs: Vec<TrustedService> = match &owner {
        Some(owner) => trusted(dir, owner).await?.into_iter().map(|t| t.log).collect(),
        None => Vec::new(),
    };
    let ids = match unit {
        Some(unit) => rows_about_in_family(dir, ADMISSION_UNIT_FAMILY, unit).await?,
        None => rows_by_family(dir, ADMISSION_UNIT_FAMILY).await?,
    };
    let now = now_ms();
    let mut all = Vec::new();
    for id in ids {
        // What is held and does not read as a row admits nothing. A withdrawal
        // is a row of the same family.
        let Loaded::Row(row) = load_row(dir, &id).await? else { continue };
        let Some(says) = (row.row_type == "scores").then(|| says(&row)).flatten() else { continue };
        if says.until_ms + READ_FOR_MS > now {
            let stands = stands(dir, &row, &says, owner.as_deref(), &logs, now).await?;
            all.push(Admission { stands, ..says });
        }
    }
    all.sort_by_key(|a| Reverse(a.from_ms));
    Ok(all)
}

/// What `row` states. What it does here is read after that.
fn says(row: &PRow) -> Option<Admission> {
    let says = row.payload.as_ref()?;
    let ms = |name: &str| says.get_text(name).and_then(Value::as_u64);
    // "… and at most `unit_lease_max_secs` after the host first held the row."
    let held_us = row.voices.iter().filter_map(|v| u64::try_from(v.first_held_us?).ok()).min();
    let until_ms = ms("valid_until")?;
    Some(Admission {
        row_id: row.id.hex(),
        unit: row.sub.clone(),
        author: row.author.clone(),
        capabilities: says.get_text("capabilities")?.as_array()?.iter().filter_map(Value::as_text).map(str::to_owned).collect(),
        from_ms: ms("asserted_at")?,
        until_ms: held_us.map_or(until_ms, |us| until_ms.min(us / 1000 + UNIT_LEASE_MAX_MS)),
        stands: Stands::NotTheOwners,
    })
}

async fn stands(
    dir: &dyn FederationDirectory,
    row: &PRow,
    says: &Admission,
    owner: Option<&str>,
    logs: &[TrustedService],
    now: u64,
) -> Result<Stands> {
    if says.author.is_none() || says.author.as_deref() != owner {
        return Ok(Stands::NotTheOwners);
    }
    if now >= says.until_ms {
        return Ok(Stands::Ended);
    }
    match withdrawn_held(dir, row).await? {
        Ok(None) => {}
        Ok(Some(_)) => return Ok(Stands::Withdrawn),
        Err(_) => return Ok(Stands::Waits { waits_for: "withdrawal" }),
    }
    if now < says.from_ms {
        return Ok(Stands::NotYet);
    }
    // The signature was proven when the row was read, for the instant it was
    // made at. A key that was taken back since then admits nothing more.
    for voice in &row.voices {
        if !in_force(dir, &voice.key, now).await? {
            return Ok(Stands::Waits { waits_for: "author_key" });
        }
    }
    let mut readings = Vec::new();
    for (statement, receipt) in receipts(dir, &row.id).await? {
        let Some(id) = statement_id_of(&statement) else { continue };
        let keys = keys_of(dir, &receipt, logs, now).await?;
        readings.push((id, read_receipt(&statement, &receipt, logs, &keys, now)));
    }
    let names: BTreeSet<String> = logs.iter().map(|l| l.service.clone()).collect();
    Ok(match receipt_rule(&readings, &names) {
        AdmissionReceipt::Runnable { .. } => Stands::Admits,
        AdmissionReceipt::Waiting(missing) => Stands::Waits { waits_for: missing.detail() },
        AdmissionReceipt::NotHeld => Stands::Waits { waits_for: "none" },
    })
}

/// Whether `key` is in force at `now`: a record of it covers the instant, and it
/// was not taken back. What cannot be told yet is not in force.
async fn in_force(dir: &dyn FederationDirectory, key: &str, now: u64) -> Result<bool> {
    match key_state_of(dir, key, i64::try_from(now)?).await {
        Ok(state) => Ok(state == KeyState::Live),
        Err(RouteReadError::Waiting { .. }) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// What is held about the key that signed `receipt`, where it is in force and
/// the receipt says that it is of one of `logs`. Whoever passes a statement on
/// can put a receipt on it, so nobody else's key is looked for.
async fn keys_of(dir: &dyn FederationDirectory, receipt: &[u8], logs: &[TrustedService], now: u64) -> Result<KeyRecordDirectory> {
    let nothing = Ok(KeyRecordDirectory::new());
    let Ok(head) = receipt_header(receipt) else { return nothing };
    let Some(key) = head.kid.and_then(|k| Digest32::try_from(k).ok()).map(|kid| identity_ref(&kid)) else { return nothing };
    let log = head.iss.as_ref().unwrap_or(&key);
    if !logs.iter().any(|l| l.service == *log) || !in_force(dir, &key, now).await? {
        return nothing;
    }
    let records = dir.edition2_statements_about(KEY_RECORD_FAMILY, &key).await?;
    Ok(key_directory_over(dir, &records.iter().map(Vec::as_slice).collect::<Vec<_>>()).await?)
}

/// The receipts held for the row `id`, each behind the statement it is for.
async fn receipts(dir: &dyn FederationDirectory, id: &RowId) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let statements = dir.edition2_voices(id).await?;
    Ok(statements.iter().flat_map(|s| receipts_of(s).into_iter().map(move |r| (s.clone(), r))).collect())
}

// ─── For the agent, which runs such code ────────────────────────────────────

/// One row as the agent's host reads it (`UnitAdmissionRow` in CIRISAgent,
/// `schemas/runtime/unit_admission.py`, which takes no member it does not know).
#[derive(Debug, Serialize)]
pub struct AdmittedRow {
    row_id: String,
    sub: String,
    author: Signer,
    capabilities: Vec<String>,
    asserted_at_ms: u64,
    valid_until_ms: u64,
    standing: bool,
    withdrawn: bool,
}

/// Who signed it.
#[derive(Debug, Serialize)]
struct Signer {
    key_id: String,
    identity_type: String,
}

/// The rows about the unit `sub`, for the agent's host, which decides with them
/// whether the unit may run. `owner` is whom that host takes for this device's
/// owner.
///
/// Left out is what the host would take for more than it is, because its model
/// has no word for it: a row that waits (for its receipt above all), a row of
/// several persons, and a row of somebody the host still takes for the owner.
///
/// # Errors
/// A read. The host lets nothing run then.
pub async fn admitted_rows(engine: &Engine, sub: &str, owner: Option<&str>) -> Result<Vec<AdmittedRow>> {
    let dir = engine.federation_directory();
    let mut rows = Vec::new();
    for row in read(engine, Some(sub)).await? {
        let Some(author) = row.author else { continue };
        let standing = row.stands != Stands::NotTheOwners;
        if matches!(row.stands, Stands::Waits { .. }) || (!standing && owner == Some(author.as_str())) {
            continue;
        }
        let roles = identity_types_of(dir.as_ref(), &author).await?.unwrap_or_default();
        rows.push(AdmittedRow {
            row_id: row.row_id,
            sub: row.unit,
            author: Signer { key_id: author, identity_type: roles.join(",") },
            capabilities: row.capabilities,
            asserted_at_ms: row.from_ms,
            valid_until_ms: row.until_ms,
            standing,
            withdrawn: row.stands == Stands::Withdrawn,
        });
    }
    Ok(rows)
}

// ─── What the owner signs ───────────────────────────────────────────────────

fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}

/// One person's row that lets `unit` run on their own devices.
fn draft_admission(pen: &Pen, unit: &Digest32, capabilities: &[String], from_ms: u64, until_ms: u64) -> Result<Draft> {
    // A set: each once, in the order of its bytes.
    let mut named: Vec<Value> = capabilities.iter().map(|c| t(c)).collect();
    named.sort_by_key(cde::encode);
    named.dedup();
    let says = Value::Map(vec![
        (t("author"), t(&pen.iss)),
        (t("dimension"), t(ADMITS)),
        (t("cohort_scope"), t("self")),
        (t("asserted_at"), Value::Uint(from_ms)),
        (t("valid_until"), Value::Uint(until_ms)),
        (t("unit"), digest_value(unit)),
        (t("capabilities"), Value::Array(named)),
    ]);
    let sub = format!("{ADMISSION_UNIT_SUB_PREFIX}{}", hex::encode(unit));
    draft_row(&pen.kid, &pen.iss, &sub, "scores", ADMISSION_UNIT_FAMILY, &says).map_err(|e| anyhow!("draft the admission: {e}"))
}

/// One person's word that they trust `log`, the identity whose key signs its
/// receipts, to have registered what it gives one for.
fn draft_trust(pen: &Pen, log: &str, at_ms: u64) -> Result<Draft> {
    let family = family_of_dimension(ACCEPTS).ok_or_else(|| anyhow!("no family holds {ACCEPTS}"))?;
    let says = Value::Map(vec![
        (t("author"), t(&pen.iss)),
        (t("dimension"), t(ACCEPTS)),
        (t("cohort_scope"), t("self")),
        (t("asserted_at"), Value::Uint(at_ms)),
        (t("trust_classes"), Value::Array(vec![t(TRANSPARENCY_CLASS)])),
        (t(SERVICE_KEY_MEMBER), t(log)),
    ]);
    draft_row(&pen.kid, &pen.iss, log, "delegates_to", &family, &says).map_err(|e| anyhow!("draft the trust: {e}"))
}

// ─── What the owner does ────────────────────────────────────────────────────

/// What the owner's acts need: their key, and this node's log.
struct Admissions {
    engine: Arc<Engine>,
    /// Where the owner's key lies, on the device that holds it.
    seeds: PathBuf,
    log: Log,
}

/// What the owner lets run.
#[derive(Deserialize)]
struct Admit {
    /// `canonical:sha256:` and the digest, as the agent names what it did not load.
    unit: String,
    capabilities: Vec<String>,
    /// How long. A day where it is left out, and at most.
    #[serde(default)]
    hours: Option<u64>,
}

impl Admit {
    fn read(&self) -> Option<(Digest32, u64)> {
        let known = !self.capabilities.is_empty() && self.capabilities.iter().all(|c| ADMISSION_CAPABILITIES.contains(&c.as_str()));
        let hours = self.hours.unwrap_or(24);
        let unit = digest(self.unit.strip_prefix(ADMISSION_UNIT_SUB_PREFIX)?)?;
        (known && (1..=24).contains(&hours)).then_some((unit, hours * 3_600_000))
    }
}

fn digest(text: &str) -> Option<Digest32> {
    let lower = text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    hex::decode(lower.then_some(text)?).ok()?.try_into().ok()
}

impl Admissions {
    async fn admit(&self, owner: &OwnerCaller, asked: &Admit) -> Result<Admission, Refusal> {
        let (unit, lasts_ms) = asked.read().ok_or_else(unread)?;
        let own = self.own_log().await.map_err(unreadable)?;
        if self.edge(owner, |t| t.log.service == own).await?.is_none() {
            // The row would wait for ever, and nobody would be told.
            let text = "You trust no log that would register this, so it would not run. Trust this device's own log first.";
            return Err(Refusal::new(Whose::Node, NO_LOG_TRUSTED, text));
        }
        let pen = self.pen(owner).await?;
        let now = now_ms();
        let draft = draft_admission(&pen.pen, &unit, &asked.capabilities, now, now + lasts_ms).map_err(not_kept)?;
        let statement = pen.sign(&draft).await.map_err(not_kept)?;
        let id = self.put(&self.register(&statement).await?).await?;
        // A row that is kept and does not admit is not one to say yes for.
        let rows = read(&self.engine, Some(&asked.unit)).await.map_err(unreadable)?;
        match rows.into_iter().find(|r| r.row_id == id.hex()) {
            Some(row) if row.stands == Stands::Admits => Ok(row),
            row => Err(not_kept(format!("row {} does not admit: {:?}", id.hex(), row.map(|r| r.stands)))),
        }
    }

    async fn withdraw(&self, owner: &OwnerCaller, row: &str) -> Result<(), Refusal> {
        let over = |s: Stands| matches!(s, Stands::Withdrawn | Stands::Ended);
        if over(self.stands_of(owner, row).await?.ok_or_else(no_such_row)?) {
            return Ok(());
        }
        let id = digest(row).map(RowId).ok_or_else(no_such_row)?;
        let statements = self.engine.federation_directory().edition2_voices(&id).await.map_err(unreadable)?;
        let statement = statements.first().ok_or_else(no_such_row)?;
        let pen = self.pen(owner).await?;
        let draft = claim_withdraw(&pen.pen, statement, None, now_ms()).map_err(not_kept)?;
        self.put(&pen.sign(&draft).await.map_err(not_kept)?).await?;
        match self.stands_of(owner, row).await? {
            Some(s) if !over(s) => Err(not_kept(format!("row {row} still stands: {s:?}"))),
            _ => Ok(()),
        }
    }

    /// Trust this node's own log: the row that says so, and the log.
    async fn trust(&self, owner: &OwnerCaller) -> Result<(String, String), Refusal> {
        let log = self.own_log().await.map_err(unreadable)?;
        let this = |t: &Trusted| t.log.service == log;
        if let Some(edge) = self.edge(owner, this).await? {
            return Ok((edge.row_id.hex(), log));
        }
        let pen = self.pen(owner).await?;
        // A node counts its OWN trust in the mesh's roots while its owner has
        // stated none. The owner's first edge ends that, whatever it is about,
        // so what they have not stated yet is stated first.
        crate::mesh_genesis::accept_trust_roots_as_owner(&self.engine, pen.signer(), &owner.owner_key_id).await.map_err(not_kept)?;
        let draft = draft_trust(&pen.pen, &log, now_ms()).map_err(not_kept)?;
        self.put(&pen.sign(&draft).await.map_err(not_kept)?).await?;
        match self.edge(owner, this).await? {
            Some(edge) => Ok((edge.row_id.hex(), log)),
            None => Err(not_kept("the edge was put and does not read")),
        }
    }

    async fn distrust(&self, owner: &OwnerCaller, row: &str) -> Result<(), Refusal> {
        let this = |t: &Trusted| t.edge.row_id.hex() == row;
        let edge = self.edge(owner, this).await?.ok_or_else(no_such_row)?;
        let pen = self.pen(owner).await?;
        let draft = accept_root_withdraw(&pen.pen, &edge.statement, now_ms()).map_err(not_kept)?;
        self.put(&pen.sign(&draft).await.map_err(not_kept)?).await?;
        match self.edge(owner, this).await? {
            Some(_) => Err(not_kept(format!("row {row} still stands"))),
            None => Ok(()),
        }
    }

    /// What the owner's own row `row` does.
    async fn stands_of(&self, owner: &OwnerCaller, row: &str) -> Result<Option<Stands>, Refusal> {
        let all = read(&self.engine, None).await.map_err(unreadable)?;
        let theirs = |r: &Admission| r.row_id == row && r.author.as_deref() == Some(&owner.owner_key_id);
        Ok(all.into_iter().find(theirs).map(|r| r.stands))
    }

    /// The owner's edge to a log that is `like` this.
    async fn edge(&self, owner: &OwnerCaller, like: impl Fn(&Trusted) -> bool) -> Result<Option<LiveAcceptance>, Refusal> {
        let all = trusted(self.engine.federation_directory().as_ref(), &owner.owner_key_id).await.map_err(unreadable)?;
        Ok(all.into_iter().find(like).map(|t| t.edge))
    }

    /// This node's own log, by the identity that signs for it.
    async fn own_log(&self) -> Result<String> {
        Ok(node_pen(&plane_engine(&self.engine)?).await?.iss)
    }

    /// The owner's key. A device they added later has one of its own; it speaks
    /// for them in other things, and this one is done where theirs is.
    async fn pen(&self, owner: &OwnerCaller) -> Result<Writer, Refusal> {
        let elsewhere = || {
            let text = "Your key is on another of your devices. Do this there: it holds on this device too.";
            Refusal::new(Whose::Node, OWNER_KEY_ELSEWHERE, text)
        };
        let key = for_owned_node_in(&self.engine, &owner.node_key_id, self.seeds.clone()).await.map_err(|e| match e {
            CapsuleRefusal::Unavailable(e) => not_kept(e),
            _ => elsewhere(),
        })?;
        let pen = Writer::of(key.local_signer_arc()).await.map_err(not_kept)?;
        if pen.iss() == owner.owner_key_id {
            Ok(pen)
        } else {
            Err(elsewhere())
        }
    }

    async fn put(&self, statement: &[u8]) -> Result<RowId, Refusal> {
        match self.engine.put_edition2_statement(statement, None).await.map_err(not_kept)? {
            StatementOutcome::Row { row_id, .. } => {
                crate::mesh_runtime::wake_store().await;
                Ok(row_id)
            }
            other => Err(not_kept(format!("the store kept it as no row of its own: {other:?}"))),
        }
    }

    /// `statement` with the receipt of this node's own log on it.
    async fn register(&self, statement: &[u8]) -> Result<Vec<u8>, Refusal> {
        let dir = self.engine.federation_directory();
        let mut issued = Vec::new();
        for id in rows_by_family(dir.as_ref(), ADMISSION_UNIT_FAMILY).await.map_err(unreadable)? {
            issued.extend(receipts(dir.as_ref(), &id).await.map_err(unreadable)?);
        }
        let node = plane_engine(&self.engine).map_err(not_kept)?;
        let receipt = self.log.register(&node, statement, &issued).await.map_err(|e| match e {
            NotRegistered::NotWhole => {
                let text = "This device's own log is not whole. It registers nothing more, so this does not run.";
                Refusal::new(Whose::Node, LOG_NOT_WHOLE, text)
            }
            NotRegistered::Failed(e) => not_kept(e),
        })?;
        with_receipts(statement, &[receipt]).ok_or_else(|| not_kept("the statement takes no receipt"))
    }
}

fn not_kept(e: impl ToString) -> Refusal {
    Refusal::new(Whose::Node, ROW_NOT_KEPT, "This could not be written down, so it does not hold.").detail(e.to_string())
}

fn unreadable(e: impl ToString) -> Refusal {
    Refusal::new(Whose::Node, ROWS_UNREADABLE, "What you allow on this device could not be read.").detail(e.to_string())
}

fn no_such_row() -> Refusal {
    Refusal::new(Whose::Node, NO_SUCH_ROW, "There is no such entry of yours on this device.")
}

// ─── Routes ─────────────────────────────────────────────────────────────────

/// The owner's routes: what code from outside may run here, and which logs they
/// trust to have registered it. `identity_dir` holds the node's key, `seeds` the
/// owner's.
pub fn admissions(engine: Arc<Engine>, identity_dir: &std::path::Path, seeds: PathBuf) -> Router {
    Router::new()
        .route("/v1/units/admitted", get(list).post(admit))
        .route("/v1/units/admitted/{row_id}", delete(withdraw))
        .route("/v1/units/transparency", get(logs).post(trust))
        .route("/v1/units/transparency/{row_id}", delete(distrust))
        .with_state(Arc::new(Admissions { engine, seeds, log: Log::beside(identity_dir) }))
}

async fn list(State(a): State<Arc<Admissions>>, headers: HeaderMap) -> Response {
    if let Err(r) = owner(&a.engine, &headers, true).await {
        return r;
    }
    answer(read(&a.engine, None).await.map(|rows| json!({ "admitted": rows })).map_err(unreadable))
}

async fn admit(State(a): State<Arc<Admissions>>, headers: HeaderMap, body: Result<Json<Admit>, JsonRejection>) -> Response {
    let owner = match owner(&a.engine, &headers, false).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let Ok(Json(asked)) = body else { return refused(unread()) };
    answer(a.admit(&owner, &asked).await.map(|row| json!(row)))
}

async fn withdraw(State(a): State<Arc<Admissions>>, Path(row): Path<String>, headers: HeaderMap) -> Response {
    match owner(&a.engine, &headers, false).await {
        Ok(owner) => answer(a.withdraw(&owner, &row).await.map(|()| json!({ "withdrawn": true }))),
        Err(r) => r,
    }
}

async fn logs(State(a): State<Arc<Admissions>>, headers: HeaderMap) -> Response {
    let owner = match owner(&a.engine, &headers, true).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let read = async {
        let own = a.own_log().await?;
        let theirs = trusted(a.engine.federation_directory().as_ref(), &owner.owner_key_id).await?;
        let named: Vec<_> = theirs.iter().map(|t| json!({ "row_id": t.edge.row_id.hex(), "service": t.log.service })).collect();
        let is_trusted = theirs.iter().any(|t| t.log.service == own);
        Ok::<_, anyhow::Error>(json!({
            "own": { "service": own, "registered": a.log.len()?, "trusted": is_trusted },
            "trusted": named,
        }))
    };
    answer(read.await.map_err(unreadable))
}

async fn trust(State(a): State<Arc<Admissions>>, headers: HeaderMap) -> Response {
    match owner(&a.engine, &headers, false).await {
        Ok(owner) => answer(a.trust(&owner).await.map(|(row_id, service)| json!({ "row_id": row_id, "service": service }))),
        Err(r) => r,
    }
}

async fn distrust(State(a): State<Arc<Admissions>>, Path(row): Path<String>, headers: HeaderMap) -> Response {
    match owner(&a.engine, &headers, false).await {
        Ok(owner) => answer(a.distrust(&owner, &row).await.map(|()| json!({ "withdrawn": true }))),
        Err(r) => r,
    }
}
