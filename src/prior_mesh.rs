//! **A 0.6 node that starts over a 0.5 home archives the earlier mesh** (0.6
//! first run, `FSD/SERVER_0_6_SETUP_API.md` §3).
//!
//! Persist v62 deletes an edition-1 store when it opens one
//! (`ciris_persist::store::edition_upgrade`, "nothing carries"). The server
//! gets there first: BEFORE persist opens the store it asks persist's own
//! finder, in dry-run mode, what the store at `data/ciris_engine.db` is. On an
//! edition-1 store (a 0.5.x home) it MOVES the home's `data/` directory (the
//! store, edge's earlier state and keys under `data/edge`, blobs, the MLS
//! state: everything 0.6 cannot read) to `<home>/archive/mesh-v1-<YYYYMMDD>/`.
//! Persist then finds no store and makes a fresh edition-2 one.
//!
//! Never moved: `identity/` (the node's keys, which 0.6 reads), the home's
//! own files (`operator.toml`, the halt latch, logs), and any store persist
//! does not prove is edition 1 (an edition-2 store, a foreign one, a read that
//! failed).
//!
//! **Crash safety.** The state file is written (atomically: temp file, then
//! rename) with `moved: false` BEFORE anything moves; the move is one
//! `rename(2)` of `data/` on the home's filesystem. A start that finds
//! `moved: false` finishes the move before persist opens. When `data/` is its
//! own mount (a rename across devices fails), each entry of `data/` is renamed
//! instead, the store file first and its sidecars right after, and the same
//! `moved: false` marker makes a crashed run resume. Nothing is ever deleted
//! at upgrade: if no rename works the start fails with the reason.
//!
//! **Lifetime.** `GET /v1/setup/status` carries `prior_mesh` until setup
//! completes (the first-run claim succeeds, [`mark_setup_complete`]), which
//! sets `archive_until` = completion + [`ARCHIVE_DAYS`]. A sweep at start and
//! every [`SWEEP_EVERY`] deletes `<home>/archive/mesh-v1-*` once
//! `archive_until` has passed ([`sweep`]).

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// The state file, in the home.
pub const STATE_FILE: &str = "prior_mesh.json";
/// The archive directory, in the home.
pub const ARCHIVE_DIR: &str = "archive";
/// Every archive of the first mesh is named with this prefix.
pub const ARCHIVE_PREFIX: &str = "mesh-v1-";
/// How long the archive is kept after setup completes.
pub const ARCHIVE_DAYS: i64 = 30;
/// How often the sweep runs after the one at start.
pub const SWEEP_EVERY: Duration = Duration::from_secs(6 * 3600);
/// The store file persist opens, under `data/`.
pub const STORE_FILE: &str = "ciris_engine.db";
/// The edition the archived mesh belonged to.
pub const EDITION: u32 = 1;

/// The state file's content. The three contract fields plus where the
/// archive is and whether the move finished.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PriorMeshState {
    /// Always 1: the 0.5.x mesh.
    pub edition: u32,
    /// When this home was reset (the archive move began).
    pub reset_at: DateTime<Utc>,
    /// When the archive may be deleted; `None` until setup completes.
    pub archive_until: Option<DateTime<Utc>>,
    /// The archive's directory name under `<home>/archive/`.
    pub archive: String,
    /// `false` from before the first rename until the last one.
    pub moved: bool,
    /// When the sweep deleted the archive, once it has.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swept_at: Option<DateTime<Utc>>,
}

impl PriorMeshState {
    /// The `prior_mesh` object `GET /v1/setup/status` serves.
    #[must_use]
    pub fn status_json(&self) -> serde_json::Value {
        serde_json::json!({
            "edition": self.edition,
            "reset_at": self.reset_at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            "archive_until": self
                .archive_until
                .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)),
        })
    }
}

/// What [`archive_earlier_mesh`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArchiveOutcome {
    /// No edition-1 store and no unfinished move: nothing touched.
    Nothing,
    /// The store is not one persist proves is edition 1 or 2; nothing touched
    /// (persist refuses it at open by itself).
    NotTouched(String),
    /// `data/` was moved into the archive (or a crashed move finished).
    Archived(PathBuf),
}

fn state_path(home: &Path) -> PathBuf {
    home.join(STATE_FILE)
}

/// Read the state file. `None` when absent (a fresh install, or a home that
/// never held a 0.5 mesh).
pub fn read_state(home: &Path) -> Result<Option<PriorMeshState>> {
    let p = state_path(home);
    match std::fs::read(&p) {
        Ok(b) => Ok(Some(
            serde_json::from_slice(&b).with_context(|| format!("parse {}", p.display()))?,
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(anyhow!("read {}: {e}", p.display())),
    }
}

fn write_state(home: &Path, st: &PriorMeshState) -> Result<()> {
    let p = state_path(home);
    let tmp = home.join(format!("{STATE_FILE}.tmp"));
    let bytes = serde_json::to_vec_pretty(st)?;
    {
        use std::io::Write as _;
        let mut f = std::fs::File::create(&tmp)
            .with_context(|| format!("create {}", tmp.display()))?;
        f.write_all(&bytes)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, &p).with_context(|| format!("rename into {}", p.display()))?;
    sync_dir(home);
    Ok(())
}

fn sync_dir(dir: &Path) {
    if let Ok(f) = std::fs::File::open(dir) {
        let _ = f.sync_all();
    }
}

/// Is the store at `db` an edition-1 (0.5.x) store? Persist's own finder,
/// dry run: it reads and closes, never writes.
pub async fn store_is_edition_one(db: &Path) -> Result<Option<bool>> {
    use ciris_persist::store::edition_upgrade::{
        delete_earlier_store, StoreFinding, StoreTarget, UpgradeMode,
    };
    let path = db.to_string_lossy().into_owned();
    let report = delete_earlier_store(StoreTarget::Sqlite(&path), UpgradeMode::DryRun)
        .await
        .map_err(|e| anyhow!("edition dry run on {}: {e}", db.display()))?;
    Ok(match report.finding {
        StoreFinding::EditionOne(_) => Some(true),
        StoreFinding::Absent | StoreFinding::EditionTwo { .. } => Some(false),
        StoreFinding::Foreign { .. } => None,
    })
}

/// A free archive name for `now`: `mesh-v1-<YYYYMMDD>`, then `-2`, `-3`, ...
fn archive_name(home: &Path, now: DateTime<Utc>) -> String {
    let base = format!("{ARCHIVE_PREFIX}{}", now.format("%Y%m%d"));
    let root = home.join(ARCHIVE_DIR);
    if !root.join(&base).exists() {
        return base;
    }
    (2..)
        .map(|n| format!("{base}-{n}"))
        .find(|n| !root.join(n).exists())
        .unwrap_or(base)
}

/// **Run before persist opens the store.** Detect a 0.5 home by its store
/// and move its `data/` into `<home>/archive/mesh-v1-<YYYYMMDD>/data`.
///
/// `now` is the reset instant (injected for tests).
pub async fn archive_earlier_mesh(
    home: &Path,
    data_dir: &Path,
    now: DateTime<Utc>,
) -> Result<ArchiveOutcome> {
    // A move that began and did not finish is finished first, whatever the
    // store now looks like (its file may already be in the archive).
    let state = match read_state(home)? {
        Some(st) if !st.moved => st,
        _ => {
            let db = data_dir.join(STORE_FILE);
            match store_is_edition_one(&db).await {
                Ok(Some(true)) => {}
                Ok(Some(false)) => return Ok(ArchiveOutcome::Nothing),
                Ok(None) => {
                    return Ok(ArchiveOutcome::NotTouched(format!(
                        "{} is not a store persist proves it made",
                        db.display()
                    )))
                }
                Err(e) => return Ok(ArchiveOutcome::NotTouched(format!("{e:#}"))),
            }
            let st = PriorMeshState {
                edition: EDITION,
                reset_at: now,
                archive_until: None,
                archive: archive_name(home, now),
                moved: false,
                swept_at: None,
            };
            std::fs::create_dir_all(home.join(ARCHIVE_DIR).join(&st.archive))
                .context("create the archive directory")?;
            // Recorded BEFORE anything moves: a crash from here on resumes.
            write_state(home, &st)?;
            st
        }
    };
    let dest_root = home.join(ARCHIVE_DIR).join(&state.archive);
    std::fs::create_dir_all(&dest_root).context("create the archive directory")?;
    let dest = dest_root.join("data");
    move_data(data_dir, &dest)?;
    let mut done = state;
    done.moved = true;
    write_state(home, &done)?;
    std::fs::create_dir_all(data_dir)
        .with_context(|| format!("recreate {}", data_dir.display()))?;
    tracing::warn!(
        archive = %dest_root.display(),
        reset_at = %done.reset_at,
        "prior mesh: this home held a 0.5 (edition-1) mesh; its data/ was moved to the \
         archive before the 0.6 store opened. Nothing was deleted. The archive is kept \
         until 30 days after setup completes"
    );
    Ok(ArchiveOutcome::Archived(dest_root))
}

/// Move `data` to `dest`: one rename when it can; else entry by entry, the
/// store first and its sidecars next.
fn move_data(data: &Path, dest: &Path) -> Result<()> {
    if !data.exists() {
        return Ok(());
    }
    if !dest.exists() && std::fs::rename(data, dest).is_ok() {
        if let Some(p) = dest.parent() {
            sync_dir(p);
        }
        if let Some(p) = data.parent() {
            sync_dir(p);
        }
        return Ok(());
    }
    // `data/` is a mount point, or an earlier run moved part of it.
    std::fs::create_dir_all(dest).with_context(|| format!("create {}", dest.display()))?;
    let order = [
        STORE_FILE.to_owned(),
        format!("{STORE_FILE}-wal"),
        format!("{STORE_FILE}-shm"),
        format!("{STORE_FILE}-journal"),
    ];
    let mut names: Vec<std::ffi::OsString> = std::fs::read_dir(data)
        .with_context(|| format!("list {}", data.display()))?
        .filter_map(|e| e.ok().map(|e| e.file_name()))
        .collect();
    names.sort_by_key(|n| {
        let s = n.to_string_lossy();
        order.iter().position(|o| *o == s).unwrap_or(order.len())
    });
    for name in names {
        let from = data.join(&name);
        let to = dest.join(&name);
        std::fs::rename(&from, &to).map_err(|e| {
            anyhow!(
                "prior mesh: could not move {} to {} ({e}); nothing was deleted. \
                 Move the 0.5 data out of {} by hand (or put the archive on the same \
                 filesystem) and start again",
                from.display(),
                to.display(),
                data.display()
            )
        })?;
    }
    sync_dir(dest);
    sync_dir(data);
    Ok(())
}

/// The `prior_mesh` object for `GET /v1/setup/status`: present from the
/// archive move until setup completes, then `None`. `None` on a fresh home.
#[must_use]
pub fn status_view(home: &Path) -> Option<serde_json::Value> {
    match read_state(home) {
        Ok(Some(st)) if st.archive_until.is_none() => Some(st.status_json()),
        Ok(_) => None,
        Err(e) => {
            tracing::warn!(error = %format!("{e:#}"), "prior mesh: state file unreadable");
            None
        }
    }
}

/// Setup completed at `now` (the first-run claim succeeded): start the
/// archive's 30 days. Idempotent; a no-op on a home with no prior mesh.
pub fn mark_setup_complete(home: &Path, now: DateTime<Utc>) -> Result<Option<PriorMeshState>> {
    let Some(mut st) = read_state(home)? else {
        return Ok(None);
    };
    if st.archive_until.is_none() {
        st.archive_until = Some(now + chrono::Duration::days(ARCHIVE_DAYS));
        write_state(home, &st)?;
        tracing::info!(
            archive_until = %st.archive_until.map(|t| t.to_rfc3339()).unwrap_or_default(),
            "prior mesh: setup complete; the archive is kept until archive_until"
        );
    }
    Ok(Some(st))
}

/// Delete `<home>/archive/mesh-v1-*` once `archive_until` has passed at `now`.
/// Returns what was deleted.
pub fn sweep(home: &Path, now: DateTime<Utc>) -> Result<Vec<PathBuf>> {
    let Some(mut st) = read_state(home)? else {
        return Ok(Vec::new());
    };
    let Some(until) = st.archive_until else {
        return Ok(Vec::new());
    };
    if now < until {
        return Ok(Vec::new());
    }
    let root = home.join(ARCHIVE_DIR);
    let mut gone = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&root) {
        for e in rd.flatten() {
            let name = e.file_name();
            if !name.to_string_lossy().starts_with(ARCHIVE_PREFIX) {
                continue;
            }
            let p = e.path();
            std::fs::remove_dir_all(&p).with_context(|| format!("delete {}", p.display()))?;
            gone.push(p);
        }
    }
    if !gone.is_empty() || st.swept_at.is_none() {
        st.swept_at = Some(now);
        write_state(home, &st)?;
        // The archive root goes too when nothing else is in it.
        let _ = std::fs::remove_dir(&root);
        tracing::info!(deleted = gone.len(), "prior mesh: archive past archive_until deleted");
    }
    Ok(gone)
}

/// Sweep now and every [`SWEEP_EVERY`] for the life of the process.
pub fn spawn_sweeper(home: PathBuf) {
    tokio::spawn(async move {
        loop {
            if let Err(e) = sweep(&home, Utc::now()) {
                tracing::warn!(error = %format!("{e:#}"), "prior mesh: sweep failed; retried next tick");
            }
            tokio::time::sleep(SWEEP_EVERY).await;
        }
    });
}
