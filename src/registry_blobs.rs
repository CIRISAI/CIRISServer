//! **Every serve node holds every build's blob** (0.7.7; CIRISServer#1074).
//!
//! The owner, 2026-12-22: a manifest uploaded to any node by a blessed key
//! flows to the serve nodes and replicates to all three. The rows travel as
//! ordinary rows at federation; the blobs do not travel by themselves. This
//! loop is the server's part of moving them, on Persist 63.3.1 and edge's
//! blob plane:
//!
//! 1. **Receipts for blobs kept before 63.3.1.** A peer takes a blob from a
//!    node only on that node's own `here` receipt. From 63.3.1 Persist's two
//!    manifest doors sign it when the bytes are stored, so the server signs
//!    nothing after `PUT /v1/builds/{row}/manifest`. A blob kept before then
//!    has none: at start, and on the slow beat, every held manifest row whose
//!    blob is held is given its receipt (`Engine::sign_manifest_receipt`),
//!    once per row per process. Every node does this: an ordinary node that
//!    took an upload is a holder the serve nodes pull from.
//! 2. **The pull.** On a node the trust root it holds seats as a serve node,
//!    each held build-manifest or file-tree row whose blob is not held
//!    (`Engine::build_blobs_missing`, a listing that judges nothing) is
//!    pulled by its row through edge (`Blobs::pull(row, None)`). Edge asks
//!    Persist's gate (`may_receive_blob`) before the pull and again when the
//!    bytes arrive, adopts them through Persist's byte door (the same check
//!    as an upload) and signs this node's `here`; the loop then asks
//!    `sign_manifest_receipt` for the row too (`InForce` where edge signed),
//!    so the node can offer the blob onward. A pull the gate ends as
//!    `withdrawn` is final and never asked again; another refusal is asked
//!    again after [`REFUSED_RETRY_PASSES`]; a pull still parked when the pass
//!    has waited [`PULL_WAIT`] stays with edge, which re-asks on the store's
//!    marks. A node without the duty pulls nothing (#1074, the plan of
//!    2026-12-22): when the Kernel's list of blobs owed exists, this call
//!    goes away.
//! 3. **Arrivals.** A build blob this node did not hold that lands here (by
//!    this loop's pull, or by edge's own owed pass) is an arrival for its
//!    version on the old build paths' clock (#1077,
//!    [`crate::registry_legacy::Arrivals`]), as an upload is: a version is
//!    never shown partly on a node that is still receiving it.
//! 4. **What the node lacks.** The rows waiting for a blob, and the approvals
//!    (`agent_files:build:{target}`) whose cited file-tree row or tree blob
//!    has not arrived, are counted ([`totals`], in the `host` block of `GET
//!    /v1/federation/metrics`). An approval keeps no blob of its own and is
//!    never pulled: its tree blob comes with the file-tree row of the same
//!    digest, and Persist promises no order between the two rows, so such an
//!    approval WAITS; it is never a refusal.
//!
//! Never here: `Engine::evict_file_tree_cache`. A serve node keeps every tree
//! blob it holds.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use ciris_persist::ask::blobs::{ManifestBlobRow, ManifestReceipt, ManifestRowKind};
use ciris_persist::federation::edition2::names::RowId;
use serde_json::json;

use crate::gone::persist::prelude::Engine;

/// The loop's beat: a row that reaches a serve node waits at most about this
/// long before its pull starts.
pub const PERIOD: Duration = Duration::from_secs(30);
/// Every this many beats the slow work runs: the receipt catch-up, and on a
/// node that is not a serve node the whole pass (it pulls nothing; it only
/// counts). About five minutes.
pub const SLOW_EVERY: u64 = 10;
/// How long one pass waits for the pulls it started to end. A pull still
/// parked then is not cancelled: edge keeps it and re-asks on the store's
/// marks, and the next pass joins it.
pub const PULL_WAIT: Duration = Duration::from_secs(20);
/// The most pulls one pass starts (edge bounds the pulls it parks too).
pub const MAX_PULLS_PER_PASS: usize = 32;
/// A pull refused by another word than `withdrawn` is asked again after this
/// many beats (about ten minutes), not on every beat.
pub const REFUSED_RETRY_PASSES: u64 = 20;
/// The blob gate's word for a withdrawn row (Persist 63.3.1's
/// `may_receive_blob`): final, never retried.
pub const GATE_WITHDRAWN: &str = "withdrawn";

static ROWS_WAITING: AtomicU64 = AtomicU64::new(0);
static APPROVALS_WAITING: AtomicU64 = AtomicU64::new(0);
static BLOBS_LANDED: AtomicU64 = AtomicU64::new(0);
static PULLS_WITHDRAWN: AtomicU64 = AtomicU64::new(0);
static PULLS_REFUSED: AtomicU64 = AtomicU64::new(0);
static RECEIPTS_SIGNED: AtomicU64 = AtomicU64::new(0);

/// The counters, for the `host` block of `GET /v1/federation/metrics`.
/// `builds_waiting_for_blob` is the manifest rows held without their blob
/// plus the approvals whose tree row or blob has not arrived, as of the
/// last pass.
#[must_use]
pub fn totals() -> serde_json::Value {
    let rows = ROWS_WAITING.load(Ordering::Relaxed);
    let approvals = APPROVALS_WAITING.load(Ordering::Relaxed);
    json!({
        "builds_waiting_for_blob": rows + approvals,
        "build_rows_waiting_for_blob": rows,
        "build_approvals_waiting": approvals,
        "build_blobs_landed": BLOBS_LANDED.load(Ordering::Relaxed),
        "build_blob_pulls_withdrawn": PULLS_WITHDRAWN.load(Ordering::Relaxed),
        "build_blob_pulls_refused": PULLS_REFUSED.load(Ordering::Relaxed),
        "build_receipts_signed": RECEIPTS_SIGNED.load(Ordering::Relaxed),
    })
}

/// A manifest row the missing walk listed: what a landing records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listed {
    /// Build or tree.
    pub kind: ManifestRowKind,
    /// The blob the row names.
    pub digest: [u8; 32],
    /// The project the row states.
    pub project: String,
    /// The version the row states.
    pub version: String,
}

impl Listed {
    /// The listing's entry, as the book keeps it.
    #[must_use]
    pub fn of(r: &ManifestBlobRow) -> (RowId, Self) {
        (
            r.row,
            Self { kind: r.kind, digest: r.digest, project: r.project.clone(), version: r.version.clone() },
        )
    }
}

/// What one walk decided.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Walk {
    /// The rows to pull this pass.
    pub pull: Vec<RowId>,
    /// Rows listed at the last walk and not now: each has landed if its blob
    /// is held now (the caller asks), or its row went away.
    pub gone: Vec<(RowId, Listed)>,
    /// The rows waiting for a blob, withdrawn rows left out.
    pub waiting: usize,
}

/// How a pull this pass started ended, as far as the pass saw it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PullOutcome {
    /// The bytes are held.
    Landed,
    /// The gate said the row is withdrawn: final.
    Withdrawn,
    /// Another refusal, by the store's word.
    Refused(String),
    /// Still parked, not started (edge busy or paused), or cancelled: the
    /// next pass asks again.
    NotEnded,
}

/// The loop's memory between passes. Pure: the walk, the outcomes and the
/// receipts are decided here and tested without a store.
#[derive(Default)]
pub struct Book {
    /// The rows listed missing at the last walk.
    missing: BTreeMap<RowId, Listed>,
    /// Rows the gate refused as withdrawn: never pulled again while listed.
    withdrawn: BTreeSet<RowId>,
    /// Rows refused by another word, and the pass they were refused at.
    refused: BTreeMap<RowId, u64>,
    /// Rows whose own receipt is settled in this process (signed, or one in
    /// force): not asked again.
    receipted: BTreeSet<RowId>,
}

impl Book {
    /// Take the listing of missing rows at pass `pass`. `may_pull` is false
    /// on a node that is not a serve node: it counts, and pulls nothing.
    pub fn walk(&mut self, listed: &[ManifestBlobRow], pass: u64, may_pull: bool) -> Walk {
        let now: BTreeMap<RowId, Listed> = listed.iter().map(Listed::of).collect();
        let gone: Vec<(RowId, Listed)> =
            self.missing.iter().filter(|(id, _)| !now.contains_key(*id)).map(|(id, l)| (*id, l.clone())).collect();
        // A row no longer listed is no longer this book's (its blob landed,
        // or the row went away): forget its refusals.
        self.withdrawn.retain(|id| now.contains_key(id));
        self.refused.retain(|id, _| now.contains_key(id));
        self.missing = now.into_iter().filter(|(id, _)| !self.withdrawn.contains(id)).collect();
        let pull = if may_pull {
            self.missing
                .keys()
                .filter(|id| self.refused.get(*id).is_none_or(|at| pass.saturating_sub(*at) >= REFUSED_RETRY_PASSES))
                .take(MAX_PULLS_PER_PASS)
                .copied()
                .collect()
        } else {
            Vec::new()
        };
        Walk { pull, gone, waiting: self.missing.len() }
    }

    /// Record how a pull ended. `Some(listed)` where the blob landed: the
    /// caller records the arrival. A landed row leaves the book now, so the
    /// next walk does not report it again.
    pub fn ended(&mut self, row: &RowId, outcome: &PullOutcome, pass: u64) -> Option<Listed> {
        match outcome {
            PullOutcome::Landed => {
                self.refused.remove(row);
                self.missing.remove(row)
            }
            PullOutcome::Withdrawn => {
                self.missing.remove(row);
                self.withdrawn.insert(*row);
                None
            }
            PullOutcome::Refused(_) => {
                self.refused.insert(*row, pass);
                None
            }
            PullOutcome::NotEnded => None,
        }
    }

    /// The held rows whose receipt is still to be asked for.
    #[must_use]
    pub fn receipts_owed(&self, held: &[ManifestBlobRow]) -> Vec<RowId> {
        held.iter().map(|r| r.row).filter(|id| !self.receipted.contains(id)).collect()
    }

    /// Record what signing a receipt answered. Only a settled answer (signed,
    /// or one already in force) is not asked again; a row whose bytes or row
    /// are not read as the manifest's, or an engine with no signer, is asked
    /// again on the next slow beat.
    pub fn receipt(&mut self, row: &RowId, answer: &ManifestReceipt) {
        if matches!(answer, ManifestReceipt::Signed(_) | ManifestReceipt::InForce) {
            self.receipted.insert(*row);
        }
    }

    /// The rows waiting for a blob now.
    #[must_use]
    pub fn waiting(&self) -> usize {
        self.missing.len()
    }
}

/// Whether the trust root this node holds seats it as a serve node.
async fn is_serve_node(engine: &Engine) -> bool {
    let Ok(me) = crate::node_key::this_node_id(engine).await else {
        return false;
    };
    crate::mesh_runtime::held_serve_seats(engine).await.iter().any(|s| *s == me)
}

/// The loop, until `shutdown` turns true.
pub fn spawn(
    engine: Arc<Engine>,
    arrivals: Arc<crate::registry_legacy::Arrivals>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    crate::workload::spawn_loop("registry_blobs", async move {
        let mut schedule = crate::loop_cadence::Cadence::new("registry_blobs", PERIOD);
        tracing::info!(
            period_secs = PERIOD.as_secs(),
            "registry blobs loop spawned (CIRISServer#1074): receipts for blobs kept before persist 63.3.1, and on a serve node the pull of every build blob it lacks"
        );
        let mut book = Book::default();
        let mut pass: u64 = 0;
        let mut was_serve: Option<bool> = None;
        loop {
            if *shutdown.borrow() {
                break;
            }
            tokio::select! {
                () = schedule.tick() => {}
                _ = shutdown.changed() => {
                    if *shutdown.borrow() { break; }
                    continue;
                }
            }
            let slow = pass % SLOW_EVERY == 0;
            // Whether the trust root seats this node is read on the slow beat
            // only (a node seated later is found within one), so a phone
            // reads it every five minutes, not every beat.
            let serve = match was_serve {
                Some(known) if !slow => known,
                _ => {
                    let serve = is_serve_node(&engine).await;
                    if was_serve != Some(serve) {
                        tracing::info!(serve_node = serve, "registry blobs: this node {} build blobs it lacks", if serve { "pulls" } else { "pulls no" });
                    }
                    was_serve = Some(serve);
                    serve
                }
            };
            if serve || slow {
                if let Err(e) = run_pass(&engine, &arrivals, &mut book, pass, serve, slow).await {
                    tracing::warn!(error = %e, "registry blobs: the pass stopped; the next one starts over");
                    schedule.pass_failed();
                }
            }
            pass = pass.wrapping_add(1);
        }
    })
}

/// One pass: receipts (slow beat), the missing walk, the pulls, the counts.
async fn run_pass(
    engine: &Arc<Engine>,
    arrivals: &crate::registry_legacy::Arrivals,
    book: &mut Book,
    pass: u64,
    serve: bool,
    slow: bool,
) -> Result<(), String> {
    if slow {
        sign_owed_receipts(engine, book).await?;
    }
    let listed = engine.build_blobs_missing().await.map_err(|e| format!("list the build blobs missing: {e}"))?;
    let walk = book.walk(&listed, pass, serve);
    // A row that left the listing landed if its blob is held now: by edge's
    // own owed pass, an upload, or a pull of an earlier pass that ended after
    // that pass stopped waiting.
    for (row, l) in &walk.gone {
        match engine.blob_len(&l.digest).await {
            Ok(Some(_)) => landed(engine, arrivals, book, row, l).await,
            Ok(None) => tracing::debug!(row = %row.hex(), "registry blobs: a row left the listing with no blob held (it went away)"),
            Err(e) => tracing::debug!(row = %row.hex(), error = %e, "registry blobs: could not read whether a blob is held"),
        }
    }
    if !walk.pull.is_empty() {
        for (row, outcome) in pull_all(&walk.pull).await {
            if let PullOutcome::Withdrawn = outcome {
                PULLS_WITHDRAWN.fetch_add(1, Ordering::Relaxed);
                tracing::info!(row = %row.hex(), "registry blobs: the row is withdrawn; its blob is not pulled again");
            }
            if let PullOutcome::Refused(word) = &outcome {
                PULLS_REFUSED.fetch_add(1, Ordering::Relaxed);
                tracing::info!(row = %row.hex(), word = %word, "registry blobs: a blob pull was refused; asked again later");
            }
            if let Some(l) = book.ended(&row, &outcome, pass) {
                landed(engine, arrivals, book, &row, &l).await;
            }
        }
    }
    ROWS_WAITING.store(book.waiting() as u64, Ordering::Relaxed);
    match approvals_waiting(engine).await {
        Ok(n) => APPROVALS_WAITING.store(n, Ordering::Relaxed),
        Err(e) => tracing::debug!(error = %e, "registry blobs: the approvals waiting could not be counted"),
    }
    Ok(())
}

/// Give every held manifest blob this node's own `here`, once per row per
/// process (Persist 63.3.1's doors sign for every blob stored since).
async fn sign_owed_receipts(engine: &Engine, book: &mut Book) -> Result<(), String> {
    let held = engine.build_blobs_held().await.map_err(|e| format!("list the build blobs held: {e}"))?;
    for row in book.receipts_owed(&held) {
        if !sign_receipt(engine, book, &row, "catch-up").await {
            // Nothing else will sign on this engine this pass.
            return Ok(());
        }
    }
    Ok(())
}

/// Sign this node's `here` for `row` (`Engine::sign_manifest_receipt`) and
/// log what came of it, every answer by name. `false` where the engine holds
/// no signing key, so the caller asks no further row this pass.
async fn sign_receipt(engine: &Engine, book: &mut Book, row: &RowId, why: &'static str) -> bool {
    match engine.sign_manifest_receipt(row).await {
        Ok(answer) => {
            match &answer {
                ManifestReceipt::Signed(r) => {
                    RECEIPTS_SIGNED.fetch_add(1, Ordering::Relaxed);
                    tracing::info!(row = %row.hex(), receipt = %r.hex(), why, "registry blobs: signed this node's receipt for a held build blob");
                }
                ManifestReceipt::InForce => {
                    tracing::debug!(row = %row.hex(), why, "registry blobs: this node's receipt for the blob is in force already");
                }
                ManifestReceipt::BytesNotHeld => {
                    tracing::info!(row = %row.hex(), why, "registry blobs: no receipt signed: the bytes held at the row's digest are not this row's manifest, or none are held");
                }
                ManifestReceipt::NoManifestRow => {
                    tracing::info!(row = %row.hex(), why, "registry blobs: no receipt signed: the row is not a held manifest row read as valid at federation");
                }
                ManifestReceipt::NoSigner => {
                    tracing::info!(row = %row.hex(), why, "registry blobs: no receipt signed: this node holds no signing key");
                    return false;
                }
            }
            book.receipt(row, &answer);
            true
        }
        Err(e) => {
            tracing::info!(row = %row.hex(), error = %e, why, "registry blobs: this node's receipt was not signed; asked again on the next slow beat");
            true
        }
    }
}

/// A build blob landed here: an arrival for its version (as an upload is),
/// for a pipeline that is not plainly ungranted. A tree blob is no arrival
/// (the old build paths' clock counts build rows and build blobs).
async fn landed(engine: &Engine, arrivals: &crate::registry_legacy::Arrivals, book: &mut Book, row: &RowId, l: &Listed) {
    BLOBS_LANDED.fetch_add(1, Ordering::Relaxed);
    tracing::info!(row = %row.hex(), kind = ?l.kind, project = %l.project, version = %l.version, "registry blobs: a build blob landed on this node");
    // Edge signs this node's `here` after it adopts pulled bytes, but it
    // adopts them through Persist's general byte door, which signs nothing;
    // make sure, so this node can offer the blob onward (`InForce` when edge
    // signed).
    sign_receipt(engine, book, row, "landed").await;
    if l.kind != ManifestRowKind::Build {
        return;
    }
    let granted = match crate::registry_builds::held_iss(engine, row).await {
        Some(iss) => crate::registry_legacy::pipeline_not_ungranted(engine, &iss, &l.project).await,
        None => true,
    };
    if granted {
        arrivals.record(&l.project, &l.version);
    }
}

/// Pull each row's blob through edge's blob plane, all at once, and wait at
/// most [`PULL_WAIT`] for each to end. No mesh or no blob plane: nothing
/// ends.
async fn pull_all(rows: &[RowId]) -> Vec<(RowId, PullOutcome)> {
    let blobs = match crate::mesh_runtime::current() {
        Some(m) => m.handle().await.as_ref().and_then(|h| h.blobs()),
        None => None,
    };
    let Some(blobs) = blobs else {
        return rows.iter().map(|r| (*r, PullOutcome::NotEnded)).collect();
    };
    let pulls = rows.iter().map(|row| {
        let blobs = blobs.clone();
        let row = *row;
        async move { (row, pull_one(&blobs, &row).await) }
    });
    futures_util::future::join_all(pulls).await
}

/// One pull by the manifest row (a public row: no room).
async fn pull_one(blobs: &ciris_edge::mesh::wire::blob::Blobs, row: &RowId) -> PullOutcome {
    let pull = match blobs.pull(ciris_edge::store_port::RowId(row.0), None).await {
        Ok(p) => p,
        Err(e) => {
            tracing::debug!(row = %row.hex(), error = %e, "registry blobs: a pull did not start");
            return PullOutcome::NotEnded;
        }
    };
    match tokio::time::timeout(PULL_WAIT, pull.done()).await {
        Ok(end) => outcome_of(&end),
        Err(_) => PullOutcome::NotEnded,
    }
}

/// Read edge's end of a pull.
fn outcome_of(end: &ciris_edge::mesh::wire::blob::PullEnd) -> PullOutcome {
    use ciris_edge::mesh::wire::blob::PullEnd;
    match end {
        PullEnd::Complete { .. } => PullOutcome::Landed,
        // The gate's word before the pull, or the byte door's for bytes that
        // landed after the withdrawal (Persist 63.4.0): both are final.
        PullEnd::Refused(name) if &*name.0 == GATE_WITHDRAWN || &*name.0 == crate::registry_builds::ROW_WITHDRAWN => PullOutcome::Withdrawn,
        PullEnd::Refused(name) => PullOutcome::Refused(name.0.to_string()),
        PullEnd::Cancelled => PullOutcome::NotEnded,
    }
}

/// The `agent_files:build:{target}` approvals held here whose cited
/// file-tree row or tree blob has not arrived: Verify reads them as waiting
/// (no refusal), and the tree blob they name is not held.
async fn approvals_waiting(engine: &Engine) -> Result<u64, String> {
    // Every `agent_files:*` row is of one family, whatever its kind and
    // target; only the `build` kind is an approval.
    let Some(family) = ciris_persist::federation::edition2::emit::family_of_dimension("agent_files:build:any:v1") else {
        return Ok(0);
    };
    let dir = engine.federation_directory();
    let ids = ciris_persist::ask::rows::rows_by_family(dir.as_ref(), &family).await.map_err(|e| e.to_string())?;
    let mut n = 0u64;
    for id in ids {
        let voices = dir.edition2_voices(&id).await.map_err(|e| e.to_string())?;
        let is_approval = voices.first().and_then(|st| ciris_persist::ask::rows::decode_statement(st).ok()).is_some_and(|r| {
            r.payload
                .get_text("dimension")
                .and_then(ciris_verify_core::cde::Value::as_text)
                .and_then(crate::registry_builds::Kind::of_dimension)
                == Some(crate::registry_builds::Kind::Approval)
        });
        if !is_approval {
            continue;
        }
        match engine.approval_standing(&id).await {
            Ok(a) if !a.blob_held && a.standing.refusal.is_none() => n += 1,
            Ok(_) => {}
            // Persist waits on a row the approval needs: it waits.
            Err(ciris_persist::ask::root::RootError::Waiting { .. }) => n += 1,
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(n: u8, kind: ManifestRowKind) -> ManifestBlobRow {
        ManifestBlobRow {
            row: RowId([n; 32]),
            kind,
            family: "provenance:build_manifest:.target".to_owned(),
            digest: [n.wrapping_add(100); 32],
            size: 10,
            project: "ciris-agent".to_owned(),
            version: "1.0.0".to_owned(),
            target: "x86_64-unknown-linux-gnu".to_owned(),
        }
    }

    #[test]
    fn a_serve_node_pulls_every_missing_row_and_an_ordinary_node_pulls_none() {
        let listed = vec![row(1, ManifestRowKind::Build), row(2, ManifestRowKind::Tree)];
        let mut serve = Book::default();
        let w = serve.walk(&listed, 0, true);
        assert_eq!(w.pull, vec![RowId([1; 32]), RowId([2; 32])]);
        assert_eq!(w.waiting, 2);
        let mut ordinary = Book::default();
        let w = ordinary.walk(&listed, 0, false);
        assert!(w.pull.is_empty());
        // It still says what it lacks.
        assert_eq!(w.waiting, 2);
    }

    #[test]
    fn a_landed_pull_leaves_the_book_once_and_is_an_arrival() {
        let mut b = Book::default();
        b.walk(&[row(1, ManifestRowKind::Build)], 0, true);
        let l = b.ended(&RowId([1; 32]), &PullOutcome::Landed, 0).expect("the landing is reported");
        assert_eq!((l.project.as_str(), l.version.as_str(), l.kind), ("ciris-agent", "1.0.0", ManifestRowKind::Build));
        assert_eq!(b.waiting(), 0);
        // The next walk no longer lists it and does not report it again.
        let w = b.walk(&[], 1, true);
        assert!(w.gone.is_empty());
    }

    #[test]
    fn a_row_whose_blob_arrives_meanwhile_is_reported_gone_for_the_caller_to_check() {
        let mut b = Book::default();
        b.walk(&[row(1, ManifestRowKind::Build), row(2, ManifestRowKind::Tree)], 0, true);
        // Between passes edge's own owed pass (or an upload) stored row 1's
        // blob: it leaves the listing. It is reported once, with what an
        // arrival records, and is not pulled.
        let w = b.walk(&[row(2, ManifestRowKind::Tree)], 1, true);
        assert_eq!(w.gone.len(), 1);
        assert_eq!(w.gone[0].0, RowId([1; 32]));
        assert_eq!(w.gone[0].1.digest, [101; 32]);
        assert_eq!(w.pull, vec![RowId([2; 32])]);
        assert_eq!(w.waiting, 1);
        let w = b.walk(&[row(2, ManifestRowKind::Tree)], 2, true);
        assert!(w.gone.is_empty());
    }

    #[test]
    fn a_withdrawn_row_is_final_and_leaves_the_count() {
        let mut b = Book::default();
        let listed = [row(1, ManifestRowKind::Build)];
        b.walk(&listed, 0, true);
        assert_eq!(b.ended(&RowId([1; 32]), &PullOutcome::Withdrawn, 0), None);
        // Still listed (Persist's listing judges nothing), never pulled again,
        // not waiting.
        for pass in 1..100 {
            let w = b.walk(&listed, pass, true);
            assert!(w.pull.is_empty(), "pass {pass}");
            assert_eq!(w.waiting, 0);
        }
    }

    #[test]
    fn another_refusal_is_asked_again_only_after_its_retry() {
        let mut b = Book::default();
        let listed = [row(1, ManifestRowKind::Tree)];
        b.walk(&listed, 0, true);
        b.ended(&RowId([1; 32]), &PullOutcome::Refused("unsolicited_blob".into()), 0);
        let w = b.walk(&listed, 1, true);
        assert!(w.pull.is_empty());
        // A refused row still waits: it is not withdrawn.
        assert_eq!(w.waiting, 1);
        let w = b.walk(&listed, REFUSED_RETRY_PASSES, true);
        assert_eq!(w.pull, vec![RowId([1; 32])]);
    }

    #[test]
    fn a_pull_that_did_not_end_is_asked_again_next_pass() {
        let mut b = Book::default();
        let listed = [row(1, ManifestRowKind::Build)];
        b.walk(&listed, 0, true);
        assert_eq!(b.ended(&RowId([1; 32]), &PullOutcome::NotEnded, 0), None);
        assert_eq!(b.walk(&listed, 1, true).pull, vec![RowId([1; 32])]);
    }

    #[test]
    fn a_pass_starts_at_most_its_share_of_pulls() {
        let listed: Vec<ManifestBlobRow> = (0..=u8::try_from(MAX_PULLS_PER_PASS).unwrap()).map(|n| row(n, ManifestRowKind::Build)).collect();
        let mut b = Book::default();
        let w = b.walk(&listed, 0, true);
        assert_eq!(w.pull.len(), MAX_PULLS_PER_PASS);
        assert_eq!(w.waiting, MAX_PULLS_PER_PASS + 1);
    }

    #[test]
    fn the_catch_up_signs_each_held_row_until_a_receipt_is_settled() {
        let held = [row(1, ManifestRowKind::Build), row(2, ManifestRowKind::Tree), row(3, ManifestRowKind::Build)];
        let mut b = Book::default();
        assert_eq!(b.receipts_owed(&held).len(), 3);
        b.receipt(&RowId([1; 32]), &ManifestReceipt::Signed(RowId([9; 32])));
        b.receipt(&RowId([2; 32]), &ManifestReceipt::InForce);
        // Bytes that are not the row's manifest: asked again next time.
        b.receipt(&RowId([3; 32]), &ManifestReceipt::BytesNotHeld);
        assert_eq!(b.receipts_owed(&held), vec![RowId([3; 32])]);
        b.receipt(&RowId([3; 32]), &ManifestReceipt::NoSigner);
        assert_eq!(b.receipts_owed(&held), vec![RowId([3; 32])]);
    }

    #[test]
    fn edge_ends_read_as_outcomes() {
        use ciris_edge::mesh::wire::blob::PullEnd;
        use ciris_edge::store_port::RefusalName;
        assert_eq!(outcome_of(&PullEnd::Refused(RefusalName(GATE_WITHDRAWN.into()))), PullOutcome::Withdrawn);
        assert_eq!(
            outcome_of(&PullEnd::Refused(RefusalName(crate::registry_builds::ROW_WITHDRAWN.into()))),
            PullOutcome::Withdrawn,
            "bytes that land after the withdrawal are not asked for again"
        );
        assert_eq!(
            outcome_of(&PullEnd::Refused(RefusalName("sender_no_receipt".into()))),
            PullOutcome::Refused("sender_no_receipt".to_owned())
        );
        assert_eq!(outcome_of(&PullEnd::Cancelled), PullOutcome::NotEnded);
    }
}
