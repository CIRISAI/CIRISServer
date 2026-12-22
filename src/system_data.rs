//! Data-management endpoints for the client's Data page — mirrors the CIRIS agent's
//! `system/data` surface ([`/home/emoore/CIRISAgent` `data_management.py`]):
//!
//! - `POST /v1/system/data/reset-account` — **data-only** wipe. Clears the persist
//!   DB (and the config/owner-binding CEG it holds) + the claim-PIN, **preserving
//!   all signing-key material** (the node + user fed-ID seeds/seals). The node stays
//!   "you"; the setup wizard re-runs on restart.
//! - `POST /v1/system/data/wipe-signing-key` — **data + keys** wipe. Additionally
//!   destroys the identity dir (Ed25519 / ML-DSA seeds, keyring, the user fed-ID
//!   under `identity/user/`) AND verify's sealed `keys_dir()` — a fresh identity on
//!   restart. Double-confirmed (`confirm` + `confirm_key_loss`; the earlier
//!   name `confirm_wallet_loss` is still accepted. The wallet feature is
//!   removed, 2026-12-13).
//! - `GET /v1/my-data/lens-identifier` — the Data page's refresh probe. The node
//!   sends no CIRISLens traces, so it reports a node-appropriate identity record
//!   (consent off, zero traces) instead of 404'ing the page.
//!
//! Both wipes are **owner-gated** (SYSTEM_ADMIN + FullAccess). Deletion is
//! file by file. What the running process holds open (on Windows the store
//! and an open log cannot be removed while open) is recorded in
//! `<home>/reset_pending.json` and removed at the next start, before any key
//! or store is opened ([`finish_pending`]); the answer names what is waiting.

use std::path::Path;
use std::sync::Arc;

use axum::{
    extract::State, http::HeaderMap, http::StatusCode, response::IntoResponse, response::Response,
    Json,
};
use crate::gone::persist::prelude::Engine;
use serde::Deserialize;
use serde_json::json;

use crate::config::ServerConfig;

#[derive(Clone)]
struct SystemDataState {
    engine: Arc<Engine>,
    cfg: ServerConfig,
}

fn err(code: StatusCode, msg: impl Into<String>) -> Response {
    (code, Json(json!({ "error": msg.into() }))).into_response()
}

/// Owner gate — SYSTEM_ADMIN + FullAccess, and **the caller must be the owner
/// themselves, not a delegate acting for them**.
///
/// Returns the [`SessionCaller`] rather than `()`. That is the fix, not a
/// refactor: this returned `Result<(), Response>` and threw the caller away, so
/// `require_verb` could not be applied here even in principle — and
/// [`CapabilityVerb::Wipe`] is on the NEVER-DELEGATABLE list
/// ([`crate::auth::gate::CapabilityVerb::never_delegatable`]), whose own doc
/// names "`/v1/system/data/*`" as the surface it protects.
///
/// The consequence was that a device-grant bearer with the narrowest possible
/// allow-list could POST `/v1/system/data/wipe-signing-key` and permanently
/// destroy this node's identity keys — `resolve_bearer` hands a `dgrant:` token
/// the owner's role and FullAccess by design, and the grant's own allow-list is
/// only consulted by the verb gate that was absent. Both the server floor and the
/// grant's constraints were bypassed by omission. `admin_ops` gates the identical
/// act correctly, which is what makes this an oversight rather than a policy.
async fn require_owner(
    engine: &Engine,
    headers: &HeaderMap,
) -> Result<crate::auth::session::SessionCaller, Response> {
    use crate::auth::roles::{Permission, UserRole};
    use crate::auth::session::resolve_bearer;

    let token = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::trim);
    let Some(token) = token else {
        return Err(err(
            StatusCode::UNAUTHORIZED,
            "missing bearer session token",
        ));
    };
    match resolve_bearer(engine, token).await {
        Ok(Some(caller))
            if caller.actor.is_none()
                && caller.role == UserRole::SystemAdmin
                && caller.permissions.contains(&Permission::FullAccess) =>
        {
            Ok(caller)
        }
        Ok(Some(caller)) if caller.actor.is_some() => Err(err(
            StatusCode::FORBIDDEN,
            "wiping this node's data or signing keys is the owner's own act and is never \
             delegatable — a delegated session cannot perform it, whatever its grant permits",
        )),
        Ok(Some(_)) => Err(err(
            StatusCode::FORBIDDEN,
            "data wipe requires the owner (SYSTEM_ADMIN) role",
        )),
        Ok(None) => Err(err(StatusCode::UNAUTHORIZED, "invalid or expired session")),
        Err(e) => Err(err(StatusCode::SERVICE_UNAVAILABLE, format!("store: {e}"))),
    }
}

/// The feature word (`features` of `GET /v1/federation/conformance`) of a node
/// whose reset and wipe also remove what an AI assistant sharing the home
/// keeps outside the data folder: Reset and Wipe remove `<home>/.env`,
/// `<home>/logs/`, `<home>/databases/` and `<home>/data_archive/`, and the
/// node's own records of the person outside `data/` (the last confirmed
/// owner, the finished calls, the setup session, the store from before 0.6);
/// Wipe also removes `<home>/secrets/`. What the running process holds open
/// (on Windows: the store, the open logs) is recorded and removed at the next
/// start, before the node opens anything ([`finish_pending`]). Both answers
/// carry `not_removed` and `finishes_on_restart`.
/// The app words its Reset and Wipe dialogs by this word, never by a
/// version: without it, the provider key and the logs stay on the device,
/// and on Windows the data does too.
pub const FEATURE_RESET_CLEARS_ASSISTANT_FILES: &str = "node:reset-clears-assistant-files";

/// One thing a reset or a wipe removes, by a FIXED name. The record of what
/// is still to clear ([`PENDING`]) stores these names, never a path: the step
/// at the next start maps a name to this home's own path, so nothing read
/// from that file is ever used as a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Item {
    /// `<home>/.env`: what an AI assistant sharing this home keeps about the
    /// person outside the data folder (the provider key in clear, the secrets
    /// master key, the model and adapter choices). FIRST in both lists: it is
    /// never held open, the assistant reads it before the node starts, and it
    /// holds the one secret that is of use off this device.
    Env,
    /// `<home>/data`: the store and everything beside it.
    Data,
    /// `<home>/databases`: where an assistant's iOS entry keeps its database
    /// when its `.env` names no other place.
    Databases,
    /// `<home>/data_archive`: an assistant's archive of older data.
    DataArchive,
    /// `<home>/archive`: this home's store from before 0.6, moved aside at
    /// the first 0.6 start ([`crate::prior_mesh`]). It is the person's data.
    PriorStore,
    /// `<home>/prior_mesh.json`: the note of that archive; it goes with it,
    /// so nothing names an archive that is gone.
    PriorStoreNote,
    /// `<home>/claim_pin`.
    ClaimPin,
    /// `<home>/.device_auth_session.json`: the setup routes' sign-in session.
    DeviceAuthSession,
    /// `<home>/logs`: chat text and history (the assistant's and the node's).
    Logs,
    /// `<home>/identity`: the federation seed, the transport identity, the
    /// keyring, this home's key store and the person's key under `user/`.
    Identity,
    /// `<home>/secrets`: the assistant's gateway secret (it signs the
    /// assistant's own session tokens; a new one is made when it is missing).
    Secrets,
    /// `<home>/audit_keys`: a hosted agent's mount for its audit signing
    /// keys. No current assistant uses it; an older one may have left keys.
    AuditKeys,
    /// `<home>/.secrets`: the same, for an older assistant's secrets.
    DotSecrets,
    /// `<home>/.ciris_keys`: an assistant's install key (in the home in a
    /// container and on a phone; on a desktop it sits in the working
    /// directory, which is not this home's to clear).
    CirisKeys,
    /// `<home>/owner_last_confirmed.json`: the owner each node key was last
    /// confirmed to have ([`crate::auth::ownership`]), read while the store's
    /// own answer is still waiting. The store that said so goes with a reset,
    /// and the node may then be claimed by someone else: a reset that left
    /// this would let the earlier owner read as the owner meanwhile.
    OwnerFile,
    /// `<home>/calls_over.json`: the ids of the person's finished calls.
    CallsOver,
    /// The key store homes shared before CIRISServer#621, when it is THIS
    /// home's ([`legacy_store_is_this_homes`]).
    LegacyKeys,
    /// `<home>/owner_binding_ends.json` ([`crate::owner_binding_ends`]): the
    /// ends of the owner's bindings a reset signed, kept so the next start
    /// puts them in the cleared store. A reset keeps it (it is what keeps the
    /// device unclaimed); a wipe removes it with the node key the ends were
    /// about (CIRISServer#1092).
    OwnerBindingEnds,
}

impl Item {
    /// A reset: the person's data goes, the identity stays.
    const RESET: &'static [Item] = &[
        Item::Env,
        Item::Data,
        Item::Databases,
        Item::DataArchive,
        Item::PriorStore,
        Item::PriorStoreNote,
        Item::ClaimPin,
        Item::DeviceAuthSession,
        Item::OwnerFile,
        Item::CallsOver,
        Item::Logs,
    ];
    /// A wipe: the data and the identity go together.
    const WIPE: &'static [Item] = &[
        Item::Env,
        Item::Data,
        Item::Databases,
        Item::DataArchive,
        Item::PriorStore,
        Item::PriorStoreNote,
        Item::ClaimPin,
        Item::DeviceAuthSession,
        Item::OwnerFile,
        Item::CallsOver,
        Item::Logs,
        Item::Identity,
        Item::Secrets,
        Item::AuditKeys,
        Item::DotSecrets,
        Item::CirisKeys,
        Item::LegacyKeys,
        Item::OwnerBindingEnds,
    ];

    const fn name(self) -> &'static str {
        match self {
            Item::Env => "env",
            Item::Data => "data",
            Item::Databases => "databases",
            Item::DataArchive => "data_archive",
            Item::PriorStore => "prior_store",
            Item::PriorStoreNote => "prior_store_note",
            Item::ClaimPin => "claim_pin",
            Item::DeviceAuthSession => "device_auth_session",
            Item::Logs => "logs",
            Item::Identity => "identity",
            Item::Secrets => "secrets",
            Item::AuditKeys => "audit_keys",
            Item::DotSecrets => "dot_secrets",
            Item::CirisKeys => "ciris_keys",
            Item::OwnerFile => "owner_file",
            Item::CallsOver => "calls_over",
            Item::LegacyKeys => "legacy_keys",
            Item::OwnerBindingEnds => "owner_binding_ends",
        }
    }

    fn named(name: &str) -> Option<Item> {
        Item::WIPE.iter().copied().find(|i| i.name() == name)
    }

    /// This home's path for the item; `None` for a legacy key store that is
    /// another install's.
    fn path(self, cfg: &ServerConfig) -> Option<std::path::PathBuf> {
        Some(match self {
            Item::Env => cfg.home.join(".env"),
            Item::Data => cfg.data_dir.clone(),
            Item::Databases => cfg.home.join("databases"),
            Item::DataArchive => cfg.home.join("data_archive"),
            Item::PriorStore => cfg.home.join(crate::prior_mesh::ARCHIVE_DIR),
            Item::PriorStoreNote => cfg.home.join(crate::prior_mesh::STATE_FILE),
            Item::ClaimPin => cfg.claim_pin_file(),
            Item::DeviceAuthSession => cfg.home.join(".device_auth_session.json"),
            Item::Logs => cfg.home.join("logs"),
            Item::Identity => cfg.identity_dir.clone(),
            Item::Secrets => cfg.home.join("secrets"),
            Item::AuditKeys => cfg.home.join("audit_keys"),
            Item::DotSecrets => cfg.home.join(".secrets"),
            Item::CirisKeys => cfg.home.join(".ciris_keys"),
            Item::OwnerFile => cfg.home.join("owner_last_confirmed.json"),
            Item::CallsOver => cfg.home.join("calls_over.json"),
            Item::OwnerBindingEnds => cfg.home.join(crate::owner_binding_ends::FILE),
            Item::LegacyKeys => {
                // `$CIRIS_HOME/keys`, else `~/ciris/keys`: it is THIS home's
                // only when it sits in this home. A node started with `--home`
                // somewhere else and no `CIRIS_HOME` deleted the DEFAULT
                // install's sealed keys on its own wipe (reproduced by the
                // agent on 5fa7027c, 2026-12-22).
                let legacy = crate::identity::legacy_keys_dir();
                if !legacy_store_is_this_homes(&legacy, &cfg.home) {
                    tracing::warn!(
                        legacy = %legacy.display(),
                        home = %cfg.home.display(),
                        "wipe: the legacy key store is not in this home and is left alone (it belongs to another install)"
                    );
                    return None;
                }
                legacy
            }
        })
    }

    /// May the node start while part of this is still on disk? Only the logs:
    /// the assistant and the node have each opened a new log by then, and a
    /// log left behind is not a reason to keep a person out. Anything else
    /// left would be the old data or the old keys under a node that was asked
    /// to forget them.
    const fn may_stay_at_start(self) -> bool {
        matches!(self, Item::Logs)
    }
}

/// Is the legacy key store `legacy` (a `keys` folder) inside `home`? Compared
/// on resolved paths where they resolve, so a symlinked home still matches.
fn legacy_store_is_this_homes(legacy: &Path, home: &Path) -> bool {
    let resolve = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    legacy.parent().is_some_and(|root| resolve(root) == resolve(home))
}

/// Remove `path`, a file or a whole folder, FILE BY FILE, going on past
/// anything that cannot be removed; what is still on disk is added to `left`.
///
/// `std::fs::remove_dir_all` stops at the first file it cannot remove. On
/// Windows the running node holds its own store open, so one call left the
/// WHOLE data folder in place and the reset still answered success (the
/// agent's run on windows-latest, 2026-12-22: all data kept, old sign-in
/// still good after the restart). A link is removed as a link and never
/// followed, so nothing outside the home is reached through one.
///
/// `skip` names files to leave alone without counting them as left.
///
/// A FOLDER is left only for what is in it. An empty folder that will not go
/// holds nothing of the person's and is not left: a folder that is its own
/// mount never goes from inside (a hosted agent's `data`, `data_archive`,
/// `logs` and `identity` are four mounts), and counting it made every start
/// after a reset refuse (found by the Bridge on 44cee676, in a container laid
/// out as CIRISManager does). A folder that is NOT empty although nothing in
/// it was reported got a file while it was being cleared: that folder is left.
fn clear(path: &Path, skip: &dyn Fn(&Path) -> bool, left: &mut Left) {
    use std::io::ErrorKind::NotFound;
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == NotFound => return,
        Err(_) => {
            left.paths.insert(path.to_path_buf());
            return;
        }
    };
    if !meta.is_dir() {
        if skip(path) {
            left.stays.insert(path.to_path_buf());
            return;
        }
        match std::fs::remove_file(path) {
            Ok(()) => {}
            Err(e) if e.kind() == NotFound => {}
            // A link to a folder is removed as a folder on Windows.
            Err(_) if meta.file_type().is_symlink() && std::fs::remove_dir(path).is_ok() => {}
            Err(_) if remove_read_only(path) => {}
            Err(_) => {
                left.paths.insert(path.to_path_buf());
            }
        }
        return;
    }
    let Ok(entries) = std::fs::read_dir(path) else {
        // A disk's own `lost+found` (a data folder that is a whole disk) is
        // root's: this process can neither read it nor have written to it.
        if path.file_name().is_some_and(|n| n == "lost+found") {
            left.stays.insert(path.to_path_buf());
        } else {
            left.paths.insert(path.to_path_buf());
        }
        return;
    };
    for entry in entries.flatten() {
        clear(&entry.path(), skip, left);
    }
    match std::fs::remove_dir(path) {
        Ok(()) => {}
        Err(e) if e.kind() == NotFound => {}
        Err(_) => {
            // It will not go. Something in it that is not accounted for was
            // written meanwhile: the folder is left. With nothing left in it
            // (a mount point, or a folder that holds only mount points) it
            // stays, and the folder above it is judged the same way.
            let late = std::fs::read_dir(path).map_or(true, |d| {
                d.flatten().any(|e| !holds(&left.paths, &e.path()) && !holds(&left.stays, &e.path()))
            });
            if late {
                left.paths.insert(path.to_path_buf());
            } else if !holds(&left.paths, path) {
                left.stays.insert(path.to_path_buf());
            }
        }
    }
}

/// What a [`clear`] could not remove (`paths`), and what it leaves without
/// counting it (`stays`): the files it was told to skip, and folders with
/// nothing left in them that will not go.
#[derive(Default)]
struct Left {
    paths: std::collections::BTreeSet<std::path::PathBuf>,
    stays: std::collections::BTreeSet<std::path::PathBuf>,
}

/// Is `p`, or anything under it, in `set`? (Paths sort by component, so what
/// is under `p` follows it.)
fn holds(set: &std::collections::BTreeSet<std::path::PathBuf>, p: &Path) -> bool {
    set.range::<Path, _>((std::ops::Bound::Included(p), std::ops::Bound::Unbounded))
        .next()
        .is_some_and(|q| q.starts_with(p))
}

/// On Windows a read-only file is not removed until its flag is cleared
/// (`std::fs::remove_dir_all` does this itself; file by file it is ours).
#[cfg(windows)]
#[allow(clippy::permissions_set_readonly_false)]
fn remove_read_only(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    let mut perms = meta.permissions();
    if !perms.readonly() {
        return false;
    }
    perms.set_readonly(false);
    std::fs::set_permissions(path, perms).is_ok() && std::fs::remove_file(path).is_ok()
}

/// Elsewhere a file's own mode does not decide whether it can be removed.
#[cfg(not(windows))]
fn remove_read_only(_path: &Path) -> bool {
    false
}

/// `path` as the answer and the log name it: relative to the home, `/` on
/// every system; by its last name alone if it is not under the home.
fn relative_name(path: &Path, home: &Path) -> String {
    match path.strip_prefix(home) {
        Ok(rel) => rel.to_string_lossy().replace('\\', "/"),
        Err(_) => path.file_name().map_or_else(String::new, |n| n.to_string_lossy().into_owned()),
    }
}

/// The record of a reset or wipe the running process could not finish:
/// `<home>/reset_pending.json`, outside `data/` and `logs/`.
const PENDING: &str = "reset_pending.json";

/// How long after the reset a log file may still have been written by the
/// process that was reset (it exits 800 ms after answering). A log newer than
/// this belongs to the process that is starting and is left alone.
const OLD_LOG_GRACE_SECS: i64 = 2;

#[derive(Debug, serde::Serialize, Deserialize)]
struct Pending {
    /// `"reset"` or `"wipe"`.
    kind: String,
    /// When it was asked for (unix seconds).
    at: i64,
    /// [`Item::name`]s still to clear.
    items: Vec<String>,
    /// The paths the LAST start could not clear, relative to the home: for a
    /// person or a host reading the file to see why the node did not start.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    could_not_clear: Vec<String>,
}

/// Write the record whole: to a second file, synced, then renamed over the
/// name. The process exits 800 ms later, so an unsynced record could come
/// back empty after a power cut, and an empty record of a wipe would read as
/// a reset.
fn write_pending(home: &Path, pending: &Pending) -> std::io::Result<()> {
    use std::io::Write as _;
    let body = serde_json::to_vec(pending).map_err(std::io::Error::other)?;
    let tmp = home.join(format!("{PENDING}.tmp"));
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(&body)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, home.join(PENDING))?;
    // The rename is made durable where a folder can be synced.
    #[cfg(unix)]
    if let Ok(dir) = std::fs::File::open(home) {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// What the person does next, in both answers. The process ends after a
/// reset or a wipe. A person at their own desktop or phone starts the app
/// again; a hosted agent stays down until its operator starts it (its manager
/// reads the clean exit as a deliberate stop and tells nobody), and its new
/// claim PIN is printed where only the operator sees it. The node cannot tell
/// the two apart, so this names both.
const STOPPED: &str = "CIRIS has stopped. Start it again to set it up. If someone else runs it for you, \
                       contact them: they have to start it and give you the new claim PIN.";

/// What a reset or wipe did, for the answer.
struct Cleared {
    /// Still on disk, relative to the home.
    not_removed: Vec<String>,
    /// The rest is recorded and is cleared at the next start.
    finishes_on_restart: bool,
    /// The record could not be written: what is left STAYS.
    record_error: Option<String>,
}

impl Cleared {
    /// `(success, message)` for the answer. Success is false only when
    /// something is left AND could not be recorded: then nothing finishes it.
    fn said(&self, all_gone: &str, short: &str) -> (bool, String) {
        if self.not_removed.is_empty() {
            return (true, format!("{all_gone} {STOPPED}"));
        }
        let n = self.not_removed.len();
        match &self.record_error {
            None => (
                true,
                format!(
                    "{short}. {n} file(s) are in use by the running app and are removed when CIRIS \
                     restarts, before it opens anything: {}. {STOPPED}",
                    self.not_removed.join(", ")
                ),
            ),
            Some(e) => (
                false,
                format!(
                    "NOT complete: {n} file(s) are in use and could not be removed, and that could not \
                     be recorded for the next start ({e}): {}",
                    self.not_removed.join(", ")
                ),
            ),
        }
    }
}

/// Remove `items` now, as far as the running process can, and record what is
/// left for [`finish_pending`].
fn clear_now(cfg: &ServerConfig, kind: &str, items: &[Item]) -> Cleared {
    let mut pending_items: Vec<Item> = Vec::new();
    let mut all_left = Vec::new();
    for &item in items {
        let Some(path) = item.path(cfg) else { continue };
        let mut left = Left::default();
        clear(&path, &|_| false, &mut left);
        if !left.paths.is_empty() {
            pending_items.push(item);
            all_left.extend(left.paths);
        }
    }
    let mut not_removed: Vec<String> = all_left.iter().map(|p| relative_name(p, &cfg.home)).collect();
    not_removed.sort();
    not_removed.dedup();
    not_removed.truncate(200);
    // An earlier record that was never finished is kept in force: its items
    // are still owed, and a wipe stays a wipe.
    let earlier = match read_pending(&cfg.home) {
        Ok(earlier) => earlier.map(|(record, _)| record),
        // An earlier record that cannot be read is left as it is: the next
        // start refuses until it can be, and finishes what it names.
        Err(e) => {
            let unfinished = !not_removed.is_empty();
            return Cleared {
                not_removed,
                finishes_on_restart: false,
                record_error: unfinished.then(|| format!("an earlier record cannot be read: {e}")),
            };
        }
    };
    if pending_items.is_empty() && earlier.is_none() {
        return Cleared { not_removed, finishes_on_restart: false, record_error: None };
    }
    let mut kind = kind.to_owned();
    if let Some(earlier) = earlier {
        if earlier.kind == "wipe" {
            kind = "wipe".to_owned();
        }
        for name in &earlier.items {
            if let Some(item) = Item::named(name) {
                if !pending_items.contains(&item) {
                    pending_items.push(item);
                }
            }
        }
    }
    let record = Pending {
        kind,
        at: chrono::Utc::now().timestamp(),
        items: pending_items.iter().map(|i| i.name().to_owned()).collect(),
        could_not_clear: Vec::new(),
    };
    match write_pending(&cfg.home, &record) {
        Ok(()) => Cleared { not_removed, finishes_on_restart: true, record_error: None },
        Err(e) => Cleared { not_removed, finishes_on_restart: false, record_error: Some(e.to_string()) },
    }
}

/// The record at `home`, if one is there. `Ok(None)` only when the home
/// plainly holds no such file. A record that reads and does not parse is
/// treated as a RESET of everything a reset removes: the data goes (both
/// kinds remove it) and no key is destroyed on a guess; the second value
/// answers `false` then, and the start says so. (The record is written
/// whole and synced, so this takes a damaged disk or a hand.)
///
/// # Errors
/// Whether the file is there cannot be told, or it is there and cannot be
/// READ. Nothing is removed and nothing is guessed: a record of a wipe that
/// was read as nothing would be finished as a reset and removed, and the node
/// would start with the old signing key (found by the Bridge on 44cee676
/// with an unreadable record; a scanner holding the file does it on Windows).
fn read_pending(home: &Path) -> std::io::Result<Option<(Pending, bool)>> {
    let path = home.join(PENDING);
    match std::fs::symlink_metadata(&path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    }
    let text = std::fs::read(&path)?;
    Ok(Some(match serde_json::from_slice::<Pending>(&text) {
        Ok(pending) => (pending, true),
        Err(_) => (
            Pending {
                kind: "reset".to_owned(),
                at: chrono::Utc::now().timestamp(),
                items: Item::RESET.iter().map(|i| i.name().to_owned()).collect(),
                could_not_clear: Vec::new(),
            },
            false,
        ),
    }))
}

/// When in a start [`finish_pending`] runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Start {
    /// Before anything else in the process: no log of this start is open yet,
    /// so every log in the home is the reset process's and goes
    /// (`ciris_server.finish_pending_reset`, which a host that opens files in
    /// the home before the node starts calls first).
    BeforeAnythingOpens,
    /// At the node's own start: this process has opened its log, so a log
    /// written after the reset is left alone.
    NodeStart,
}

/// Finish a reset or wipe the last process of this home could not. Run at
/// every start BEFORE any key or store of the home is opened
/// ([`ServerConfig::ensure_dirs`]), and earlier still by a host that opens
/// files in the home itself (the assistant opens the shared store before the
/// node starts, so on Windows the node's own step would meet it in use).
/// Returns whether there was anything to finish.
///
/// Nothing at start did this before 0.7.6, so on Windows a reset removed
/// nothing and a wipe removed the keys and kept the data.
///
/// # Errors
/// Something other than a log is still in use after ten seconds of tries. The
/// record stays and names the paths; the node does NOT start on the old data.
/// Also when the record itself cannot be removed, since a start that left it
/// would clear the new node's data at the start after.
pub fn finish_pending(cfg: &ServerConfig, start: Start) -> anyhow::Result<bool> {
    finish_pending_within(cfg, start, 20, std::time::Duration::from_millis(500))
}

fn finish_pending_within(
    cfg: &ServerConfig,
    start: Start,
    tries: u32,
    pause: std::time::Duration,
) -> anyhow::Result<bool> {
    // Whatever holds the record (a scanner) usually lets go within a second
    // or two: it is read inside the same tries before the start refuses.
    let mut read = read_pending(&cfg.home);
    for _ in 1..tries {
        if read.is_ok() {
            break;
        }
        std::thread::sleep(pause);
        read = read_pending(&cfg.home);
    }
    let pending = read.map_err(|e| {
        anyhow::anyhow!(
            "a reset or wipe of {} may be waiting to be finished, and its record {} cannot be read ({e}). \
             Nothing was removed and CIRIS does not start on it. Close every CIRIS window, or restart the \
             computer, and start CIRIS again.",
            cfg.home.display(),
            cfg.home.join(PENDING).display()
        )
    })?;
    let Some((mut pending, parsed)) = pending else {
        return Ok(false);
    };
    if !parsed {
        // Said on the console too: this can run before any log is open.
        let said = "the record of a waiting reset or wipe did not parse. It is finished as a RESET: the data goes and \
                    the signing keys are KEPT. If a wipe was waiting, the keys have NOT been destroyed: wipe again.";
        eprintln!("ciris-server: {said}");
        tracing::error!(record = %cfg.home.join(PENDING).display(), "{said}");
    }
    let items: Vec<Item> = pending.items.iter().filter_map(|n| Item::named(n)).collect();
    let old_log_until = pending.at.saturating_add(OLD_LOG_GRACE_SECS);
    // At the node's start, a log written after the reset belongs to the
    // process starting now.
    let newer_log = move |p: &Path| {
        start == Start::NodeStart
            && std::fs::metadata(p)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .is_some_and(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX) > old_log_until)
    };
    let mut blocking = Left::default();
    let mut logs_left = Left::default();
    for attempt in 0..tries.max(1) {
        blocking = Left::default();
        logs_left = Left::default();
        for &item in &items {
            let Some(path) = item.path(cfg) else { continue };
            if item.may_stay_at_start() {
                clear(&path, &newer_log, &mut logs_left);
            } else {
                clear(&path, &|_| false, &mut blocking);
            }
        }
        if blocking.paths.is_empty() {
            break;
        }
        if attempt + 1 < tries {
            std::thread::sleep(pause);
        }
    }
    let names = |paths: &std::collections::BTreeSet<std::path::PathBuf>| -> Vec<String> {
        let mut n: Vec<String> = paths.iter().map(|p| relative_name(p, &cfg.home)).collect();
        n.sort();
        n.dedup();
        n.truncate(50);
        n
    };
    if !blocking.paths.is_empty() {
        let left = names(&blocking.paths);
        pending.could_not_clear.clone_from(&left);
        let _ = write_pending(&cfg.home, &pending);
        tracing::error!(
            kind = %pending.kind,
            home = %cfg.home.display(),
            left = ?left,
            "a reset the owner asked for is NOT finished: these could not be removed; the node does not start on the old data"
        );
        anyhow::bail!(
            "a {} of this CIRIS home was asked for and is not finished: {} path(s) under {} are in use and \
             could not be removed ({}). Close every CIRIS window, or restart the computer, \
             and start CIRIS again. It does not open the old data.",
            pending.kind,
            blocking.paths.len(),
            cfg.home.display(),
            left.join(", "),
        );
    }
    std::fs::remove_file(cfg.home.join(PENDING)).or_else(|e| {
        if e.kind() == std::io::ErrorKind::NotFound { Ok(()) } else { Err(e) }
    }).map_err(|e| {
        anyhow::anyhow!(
            "a {} of this CIRIS home is finished but its record {} could not be removed ({e}); \
             the node does not start, because the next start would clear the new data",
            pending.kind,
            cfg.home.join(PENDING).display()
        )
    })?;
    tracing::warn!(
        kind = %pending.kind,
        record_parsed = parsed,
        cleared = ?items.iter().map(|i| i.name()).collect::<Vec<_>>(),
        logs_left = ?names(&logs_left.paths),
        "finished the reset the last process could not: the files it held open are removed; starting as first run"
    );
    Ok(true)
}

// ─── POST /v1/system/data/reset-account (data-only) ──────────────────────────

#[derive(Debug, Deserialize)]
struct ResetAccountRequest {
    #[serde(default)]
    confirm: bool,
    #[serde(default)]
    #[allow(dead_code)]
    reason: Option<String>,
}

async fn reset_account(
    State(st): State<SystemDataState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let caller = match require_owner(&st.engine, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    // Belt and braces: the gate above refuses a delegated session outright, and
    // this asks the verb question the never-list answers, so a future change to
    // either one alone cannot re-open the path.
    if let Some(resp) =
        crate::auth::gate::require_verb(&caller, crate::auth::gate::CapabilityVerb::Wipe)
    {
        return resp;
    }
    let req: ResetAccountRequest = serde_json::from_slice(&body).unwrap_or(ResetAccountRequest {
        confirm: false,
        reason: None,
    });
    if !req.confirm {
        return err(
            StatusCode::BAD_REQUEST,
            "confirmation required: set confirm=true",
        );
    }

    // CIRISServer#1092: the reset ends the owner's bindings of this node, so
    // the device stays unclaimed until somebody claims it in first-time
    // setup. Signed BEFORE anything is removed; then the record that finishes
    // a reset at the next start is written, so a crash from here on still
    // ends as a whole reset; then the ends are kept and put; then the clear.
    let ownership = end_ownership_for_reset(&st.engine, &st.cfg).await;
    let had_record = !matches!(read_pending(&st.cfg.home), Ok(None));
    let own_record = !had_record
        && write_pending(
            &st.cfg.home,
            &Pending {
                kind: "reset".to_owned(),
                at: chrono::Utc::now().timestamp(),
                items: Item::RESET.iter().map(|i| i.name().to_owned()).collect(),
                could_not_clear: Vec::new(),
            },
        )
        .is_ok();
    let ownership = match ownership {
        ResetOwnership::Ended(ends) => match crate::owner_binding_ends::save(&st.cfg.home, &ends) {
            Ok(()) => {
                crate::owner_binding_ends::note_ended(&ends);
                crate::owner_binding_ends::put_all(&st.engine, &ends).await;
                ResetOwnership::Ended(ends)
            }
            Err(e) => ResetOwnership::NotEnded(format!("the signed ends could not be kept for the next start: {e}")),
        },
        other => other,
    };
    let mut cleared = clear_now(&st.cfg, "reset", Item::RESET);
    // The record written above is ours: with nothing left it finishes nothing.
    if own_record && cleared.not_removed.is_empty() {
        let _ = std::fs::remove_file(st.cfg.home.join(PENDING));
        cleared.finishes_on_restart = false;
    }
    tracing::warn!(
        wiped = "data-only",
        not_removed = cleared.not_removed.len(),
        finishes_on_restart = cleared.finishes_on_restart,
        "DATA RESET — store, config, the assistant's .env and the logs cleared; signing keys PRESERVED"
    );
    let (success, message) = cleared.said(
        "Account data reset. Signing key preserved.",
        "Account data reset",
    );
    exit_after_response("data-only reset");
    (
        StatusCode::OK,
        Json(json!({
            "data": {
                "success": success,
                "message": message,
                "signing_key_preserved": true,
                // Asked to go and still on disk when this was answered,
                // relative to the home (on Windows: the open store, an open
                // log). Empty: all went.
                "not_removed": cleared.not_removed,
                // What is left is recorded and removed at the next start,
                // before the node opens anything.
                "finishes_on_restart": cleared.finishes_on_restart,
                // CIRISServer#1092: `ended` (the owner's bindings of this
                // node were ended: it stays unclaimed until somebody claims
                // it), `unowned` (there was none), or `not_ended` (the
                // owner's key did not open here: the binding comes back
                // over the mesh and the node reads as owned again).
                "ownership": ownership.word(),
                "owner_bindings_ended": ownership.count(),
                "ownership_not_ended": ownership.not_ended(),
            }
        })),
    )
        .into_response()
}

/// What a reset did about the owner's bindings of this node (CIRISServer#1092).
enum ResetOwnership {
    /// The node read no owner.
    Unowned,
    /// The owner's bindings were ended; the signed ends.
    Ended(crate::owner_binding_ends::Ends),
    /// They were not, and why. The reset goes on.
    NotEnded(String),
}

impl ResetOwnership {
    fn word(&self) -> &'static str {
        match self {
            Self::Unowned => "unowned",
            Self::Ended(_) => "ended",
            Self::NotEnded(_) => "not_ended",
        }
    }
    fn count(&self) -> usize {
        match self {
            Self::Ended(e) => e.bindings.len(),
            _ => 0,
        }
    }
    fn not_ended(&self) -> serde_json::Value {
        match self {
            Self::NotEnded(why) => {
                tracing::warn!(reason_id = "system_data.reset.ownership_not_ended", detail = %why, "reset: the owner's binding was NOT ended");
                json!({
                    "error": "The owner's key could not be opened on this device, so its ownership was not ended. After the reset it will read as owned by the same person again.",
                    "reason_id": "system_data.reset.ownership_not_ended",
                    "detail": why,
                })
            }
            _ => serde_json::Value::Null,
        }
    }
}

/// Sign the end of every owner binding of this node with the owner's own key,
/// opened for this reset (`owner_signer_capsule::for_owned_node_in`, which
/// checks it is the node's owner's). A node whose owner's key is elsewhere (a
/// hosted node) is reset all the same, and the answer says the ownership was
/// not ended.
async fn end_ownership_for_reset(engine: &Arc<Engine>, cfg: &ServerConfig) -> ResetOwnership {
    let node = match crate::node_key::this_node_id(engine).await {
        Ok(n) => n,
        Err(e) => return ResetOwnership::NotEnded(format!("this node's key id: {e:#}")),
    };
    match crate::auth::ownership::node_owner(engine, &node).await {
        Ok(None) => return ResetOwnership::Unowned,
        Ok(Some(_)) => {}
        Err(e) => return ResetOwnership::NotEnded(format!("the owner reading: {e}")),
    }
    let capsule = match crate::owner_signer_capsule::for_owned_node_in(engine, &node, crate::user_seed_dir(cfg)).await {
        Ok(c) => c,
        Err(e) => return ResetOwnership::NotEnded(format!("the owner's key: {e}")),
    };
    end_ownership_with_pen(engine, capsule.local_signer(), &node).await
}

/// [`end_ownership_for_reset`] with the owner's pen already open.
async fn end_ownership_with_pen(
    engine: &Engine,
    owner_signer: &crate::gone::persist::prelude::LocalSigner,
    node: &str,
) -> ResetOwnership {
    match crate::owner_binding_ends::sign_ends(engine, owner_signer, node).await {
        Ok(Some(ends)) => {
            tracing::warn!(node = %node, owner = %ends.owner, bindings = ends.bindings.len(),
                "reset: the owner's bindings of this node are ENDED (signed by the owner); it stays unclaimed until somebody claims it");
            ResetOwnership::Ended(ends)
        }
        Ok(None) => ResetOwnership::Unowned,
        Err(e) => ResetOwnership::NotEnded(e),
    }
}

/// Schedule a clean process exit shortly after the current response flushes.
///
/// A wipe clears the persist DB (and, for the key wipe, the signing keys) out
/// from under THIS still-running process, which keeps open handles — so every
/// subsequent query death-spirals with "disk I/O error" (observed in the field).
/// The data are already the desired clean state; the only consistent way back is
/// a fresh boot, which re-runs first-run (the 0.5.58 `open_or_create` unbrick
/// mints a new identity, migrations re-apply, the claim PIN reprints). So we
/// exit ~800ms after responding (enough for the body to reach the client): a
/// desktop launcher / systemd / the operator restarts into the setup wizard.
/// Mirrors the CIRIS agent's wipe-then-restart.
fn exit_after_response(kind: &'static str) {
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(800)).await;
        tracing::warn!(
            wipe = kind,
            "post-wipe: exiting so the node restarts clean into first-run \
             (avoids the disk-I/O death-spiral against the wiped DB)"
        );
        std::process::exit(0);
    });
}

// ─── POST /v1/system/data/wipe-signing-key (data + keys) ──────────────────────

#[derive(Debug, Deserialize)]
struct WipeSigningKeyRequest {
    #[serde(default)]
    confirm: bool,
    /// The second confirmation: the signing key is destroyed.
    #[serde(default)]
    confirm_key_loss: bool,
    /// The second confirmation under its earlier name (clients before the
    /// wallet removal send this one). Either is accepted.
    #[serde(default)]
    confirm_wallet_loss: bool,
    #[serde(default)]
    #[allow(dead_code)]
    reason: Option<String>,
}

async fn wipe_signing_key(
    State(st): State<SystemDataState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let caller = match require_owner(&st.engine, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    if let Some(resp) =
        crate::auth::gate::require_verb(&caller, crate::auth::gate::CapabilityVerb::Wipe)
    {
        return resp;
    }
    let req: WipeSigningKeyRequest =
        serde_json::from_slice(&body).unwrap_or(WipeSigningKeyRequest {
            confirm: false,
            confirm_key_loss: false,
            confirm_wallet_loss: false,
            reason: None,
        });
    if !req.confirm {
        return err(
            StatusCode::BAD_REQUEST,
            "confirmation required: set confirm=true",
        );
    }
    if !(req.confirm_key_loss || req.confirm_wallet_loss) {
        return err(
            StatusCode::BAD_REQUEST,
            "DANGER: set confirm_key_loss=true — this destroys the signing key; \
             this identity cannot be recovered",
        );
    }

    let cleared = clear_now(&st.cfg, "wipe", Item::WIPE);
    tracing::warn!(
        wiped = "data+keys",
        not_removed = cleared.not_removed.len(),
        finishes_on_restart = cleared.finishes_on_restart,
        "IDENTITY WIPE — data + signing keys destroyed; fresh identity on restart"
    );
    let (success, message) = cleared.said(
        "Signing key and all data wiped. This identity is permanently destroyed.",
        "Signing key and data wiped",
    );
    exit_after_response("data+keys");
    (
        StatusCode::OK,
        Json(json!({
            "data": {
                "success": success,
                "message": message,
                "signing_key_destroyed": true,
                // Kept for one release: clients before the wallet removal
                // read it (as optional).
                "wallet_access_destroyed": true,
                "not_removed": cleared.not_removed,
                "finishes_on_restart": cleared.finishes_on_restart,
            }
        })),
    )
        .into_response()
}

// ─── GET /v1/my-data/lens-identifier ──────────────────────────────────────────

async fn lens_identifier(State(st): State<SystemDataState>) -> Response {
    use sha2::{Digest, Sha256};
    let agent_id = st.cfg.key_id.clone();
    // Stable display hash (the key_id already encodes the pubkey fingerprint, so
    // hashing it is a stable per-identity id matching the agent's hash-of-key shape).
    let agent_id_hash = {
        let digest = Sha256::digest(agent_id.as_bytes());
        hex::encode(digest)[..16].to_string()
    };
    // A node sends no CIRISLens traces — report an honest "no telemetry shared" record
    // so the Data page loads instead of 404'ing.
    Json(json!({
        "data": {
            "agent_id_hash": agent_id_hash,
            "agent_id": agent_id,
            "consent_given": false,
            "consent_timestamp": serde_json::Value::Null,
            "trace_level": serde_json::Value::Null,
            "traces_sent": 0,
            "endpoint_url": serde_json::Value::Null,
        }
    }))
    .into_response()
}

/// The system-data + my-data router.
///
/// `agent_attached`: an assistant is folded onto this node. Its own
/// `GET /v1/my-data/lens-identifier` carries what the node's cannot (the
/// assistant's `federation_consents` and `trace_level`; the app's Data screen
/// reads both), so with an assistant attached the node does not serve that
/// path and the read is passed on to it like any route the node does not
/// serve. A node with no assistant answers for itself.
pub fn router(engine: Arc<Engine>, cfg: ServerConfig, agent_attached: bool) -> axum::Router {
    let r = axum::Router::new()
        .route(
            "/v1/system/data/reset-account",
            axum::routing::post(reset_account),
        )
        .route(
            "/v1/system/data/wipe-signing-key",
            axum::routing::post(wipe_signing_key),
        );
    let r = if agent_attached {
        r
    } else {
        r.route(
            "/v1/my-data/lens-identifier",
            axum::routing::get(lens_identifier),
        )
    };
    r.with_state(SystemDataState { engine, cfg })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn home(tag: &str) -> std::path::PathBuf {
        let h = std::env::temp_dir().join(format!(
            "ciris-reset-{tag}-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        std::fs::create_dir_all(&h).expect("home");
        h
    }

    fn cfg_at(home: &Path) -> ServerConfig {
        ServerConfig::from_home(home.to_path_buf(), "ciris-node-bootstrap-wipe-test".to_string()).expect("config")
    }

    /// A home as an install with an assistant leaves it.
    fn fill(home: &Path) {
        for d in ["data/sub", "logs", "identity/keys", "secrets", "audit_keys", ".secrets", ".ciris_keys"] {
            std::fs::create_dir_all(home.join(d)).expect("dir");
        }
        for f in [
            ".env",
            "claim_pin",
            "data/ciris_engine.db",
            "data/sub/more",
            "logs/ciris.log",
            "identity/ed25519.sealed",
            "identity/keys/k",
            "secrets/gateway.secret.enc",
            "audit_keys/audit.pem",
            ".secrets/old",
            ".ciris_keys/secrets_master.key",
            "owner_last_confirmed.json",
            "install.json",
        ] {
            std::fs::write(home.join(f), b"marker-word").expect("file");
        }
    }

    /// Make a folder's files impossible to remove, as a file in use is on
    /// Windows: nothing can be unlinked from a folder that is not writable.
    #[cfg(unix)]
    fn hold(dir: &Path, held: bool) {
        use std::os::unix::fs::PermissionsExt;
        let mode = if held { 0o555 } else { 0o755 };
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)).expect("chmod");
    }

    /// Root removes from a read-only folder; the held-file tests mean nothing then.
    #[cfg(unix)]
    fn is_root() -> bool {
        // SAFETY: geteuid has no preconditions and cannot fail.
        unsafe { libc::geteuid() == 0 }
    }

    #[test]
    fn a_reset_removes_the_data_the_env_and_the_logs_and_keeps_the_identity() {
        let h = home("plain");
        fill(&h);
        let cfg = cfg_at(&h);
        let c = clear_now(&cfg, "reset", Item::RESET);
        assert!(c.not_removed.is_empty(), "{:?}", c.not_removed);
        assert!(!c.finishes_on_restart);
        for gone in [".env", "claim_pin", "data", "logs"] {
            assert!(!h.join(gone).exists(), "{gone} is still there");
        }
        for kept in [
            "identity/ed25519.sealed",
            "identity/keys/k",
            "secrets/gateway.secret.enc",
            "audit_keys/audit.pem",
            ".secrets/old",
            ".ciris_keys/secrets_master.key",
            "install.json",
        ] {
            assert!(h.join(kept).exists(), "{kept} went with a reset");
        }
        // The node may be claimed by someone else after a reset: the owner it
        // last confirmed must not outlive the store that confirmed them.
        assert!(!h.join("owner_last_confirmed.json").exists(), "the earlier owner outlived the reset");
        assert!(!h.join(PENDING).exists(), "nothing was left, so nothing is recorded");
        let _ = std::fs::remove_dir_all(&h);
    }

    /// CIRISServer#1092: the ends of the owner's bindings a reset signed stay
    /// in the home through the reset (they keep the device unclaimed at the
    /// next start), and a wipe removes them with the node key.
    #[test]
    fn a_reset_keeps_the_owners_binding_ends_and_a_wipe_removes_them() {
        let h = home("ends");
        fill(&h);
        std::fs::write(h.join(crate::owner_binding_ends::FILE), b"{}").expect("ends");
        let cfg = cfg_at(&h);
        let c = clear_now(&cfg, "reset", Item::RESET);
        assert!(c.not_removed.is_empty(), "{:?}", c.not_removed);
        assert!(h.join(crate::owner_binding_ends::FILE).exists(), "a reset removed the ends it signed");
        let c = clear_now(&cfg, "wipe", Item::WIPE);
        assert!(c.not_removed.is_empty(), "{:?}", c.not_removed);
        assert!(!h.join(crate::owner_binding_ends::FILE).exists(), "a wipe left the ends behind");
        let _ = std::fs::remove_dir_all(&h);
    }

    /// CIRISServer#1092: a reset interrupted between signing the ends and
    /// clearing the store. The route writes the record that finishes a reset
    /// BEFORE the ends are kept and anything is removed, so the next start
    /// clears the store before it opens it, and the ends are still there to
    /// be put in the cleared store.
    #[test]
    fn a_reset_cut_off_after_signing_is_finished_at_the_next_start_and_keeps_the_ends() {
        let h = home("ends-crash");
        fill(&h);
        let record = Pending {
            kind: "reset".to_owned(),
            at: chrono::Utc::now().timestamp() - 10,
            items: Item::RESET.iter().map(|i| i.name().to_owned()).collect(),
            could_not_clear: Vec::new(),
        };
        write_pending(&h, &record).expect("the record");
        std::fs::write(h.join(crate::owner_binding_ends::FILE), b"{}").expect("ends");
        // The process stopped here: nothing was removed.
        assert!(finish_pending(&cfg_at(&h), Start::NodeStart).expect("finish"));
        assert!(!h.join("data").exists(), "the store from before the reset was not cleared");
        assert!(h.join("identity/ed25519.sealed").exists(), "a reset keeps the node key");
        assert!(h.join(crate::owner_binding_ends::FILE).exists(), "finishing the reset lost the ends");
        assert!(!h.join(PENDING).exists());
        let _ = std::fs::remove_dir_all(&h);
    }

    /// CIRISServer#1092: what the reset answers when the owner's key does not
    /// open here, by its own id.
    #[test]
    fn a_reset_that_could_not_end_the_ownership_says_so_by_its_own_id() {
        let o = ResetOwnership::NotEnded("the owner's key: not here".to_owned());
        assert_eq!(o.word(), "not_ended");
        assert_eq!(o.count(), 0);
        let v = o.not_ended();
        assert_eq!(v["reason_id"], "system_data.reset.ownership_not_ended");
        assert_eq!(ResetOwnership::Unowned.word(), "unowned");
        assert!(ResetOwnership::Unowned.not_ended().is_null());
    }

    #[test]
    fn a_wipe_removes_the_identity_and_the_assistants_secrets_too() {
        let h = home("wipe");
        fill(&h);
        let cfg = cfg_at(&h);
        let c = clear_now(&cfg, "wipe", Item::WIPE);
        assert!(c.not_removed.is_empty(), "{:?}", c.not_removed);
        for gone in [
            ".env",
            "claim_pin",
            "data",
            "logs",
            "identity",
            "secrets",
            "audit_keys",
            ".secrets",
            ".ciris_keys",
            "owner_last_confirmed.json",
        ] {
            assert!(!h.join(gone).exists(), "{gone} is still there");
        }
        assert!(h.join("install.json").exists(), "install.json is not the person's data");
        let _ = std::fs::remove_dir_all(&h);
    }

    /// The Windows case (the agent's run on windows-latest, 2026-12-22): the
    /// store is in use. Everything else still goes, what is left is named and
    /// recorded, and the next start removes it before anything is opened.
    #[cfg(unix)]
    #[test]
    fn a_file_in_use_does_not_keep_the_rest_and_the_next_start_finishes_it() {
        if is_root() {
            return;
        }
        let h = home("held");
        fill(&h);
        std::fs::create_dir_all(h.join("data/held")).expect("held");
        std::fs::write(h.join("data/held/store.db"), b"marker-word").expect("store");
        hold(&h.join("data/held"), true);
        let cfg = cfg_at(&h);

        let c = clear_now(&cfg, "reset", Item::RESET);
        assert_eq!(c.not_removed, vec!["data/held/store.db".to_owned()]);
        assert!(c.finishes_on_restart);
        let (success, message) = c.said("all gone", "Account data reset");
        assert!(success, "recorded, so the restart finishes it");
        assert!(message.contains("removed when CIRIS restarts"), "{message}");
        // Everything that could go went: one whole-folder delete used to stop
        // at the first file in use and leave ALL of data/.
        for gone in [".env", "claim_pin", "data/ciris_engine.db", "data/sub", "logs"] {
            assert!(!h.join(gone).exists(), "{gone} is still there");
        }

        // The next start, with the file STILL in use: the node does not start,
        // the record stays and names what is in the way.
        let refused = finish_pending_within(&cfg, Start::NodeStart, 1, std::time::Duration::ZERO).expect_err("a start on the old data");
        assert!(refused.to_string().contains("data/held/store.db"), "{refused}");
        let record: Pending = serde_json::from_str(&std::fs::read_to_string(h.join(PENDING)).expect("record")).expect("json");
        assert_eq!(record.kind, "reset");
        assert_eq!(record.could_not_clear, vec!["data/held/store.db".to_owned()]);

        // The file is free (the old process is gone): the start finishes it.
        hold(&h.join("data/held"), false);
        assert!(finish_pending(&cfg, Start::NodeStart).expect("the start that finishes the reset"));
        assert!(!h.join("data").exists(), "the data is gone before anything is opened");
        assert!(!h.join(PENDING).exists(), "the record is removed, so the next start clears nothing");
        assert!(h.join("identity/ed25519.sealed").exists(), "a reset keeps the identity");
        // And a start with no record does nothing.
        std::fs::create_dir_all(h.join("data")).expect("new data");
        std::fs::write(h.join("data/new.db"), b"new").expect("new store");
        assert!(!finish_pending(&cfg, Start::NodeStart).expect("no record"));
        assert!(h.join("data/new.db").exists(), "a start without a record removes nothing");
        let _ = std::fs::remove_dir_all(&h);
    }

    /// A wipe whose data is in use: the keys and the data go TOGETHER at the
    /// next start (on Windows the keys went and the data stayed).
    #[cfg(unix)]
    #[test]
    fn a_wipe_with_the_store_in_use_takes_the_data_at_the_next_start() {
        if is_root() {
            return;
        }
        let h = home("held-wipe");
        fill(&h);
        hold(&h.join("data/sub"), true);
        let cfg = cfg_at(&h);
        let c = clear_now(&cfg, "wipe", Item::WIPE);
        assert_eq!(c.not_removed, vec!["data/sub/more".to_owned()]);
        assert!(c.finishes_on_restart);
        assert!(!h.join("identity").exists());
        hold(&h.join("data/sub"), false);
        finish_pending(&cfg, Start::BeforeAnythingOpens).expect("finish");
        assert!(!h.join("data").exists());
        assert!(!h.join(PENDING).exists());
        let _ = std::fs::remove_dir_all(&h);
    }

    /// At the next start the assistant and the node have each opened a new
    /// log. Logs older than the reset go; a newer one is left alone, and a log
    /// that cannot go never keeps the node from starting.
    #[test]
    fn the_next_start_removes_old_logs_and_leaves_the_new_one() {
        let h = home("logs");
        std::fs::create_dir_all(h.join("logs")).expect("logs");
        let at = chrono::Utc::now().timestamp() - 600;
        let old = h.join("logs/old.log");
        let new = h.join("logs/new.log");
        std::fs::write(&old, b"marker-word").expect("old");
        std::fs::write(&new, b"this start").expect("new");
        let stamp = |p: &Path, secs: i64| {
            let t = std::time::UNIX_EPOCH + std::time::Duration::from_secs(u64::try_from(secs).expect("time"));
            std::fs::File::options().write(true).open(p).expect("open").set_modified(t).expect("mtime");
        };
        stamp(&old, at - 30);
        stamp(&new, at + 120);
        write_pending(&h, &Pending { kind: "reset".into(), at, items: vec!["logs".into()], could_not_clear: vec![] })
            .expect("record");
        finish_pending(&cfg_at(&h), Start::NodeStart).expect("logs never block a start");
        assert!(!old.exists(), "the reset process's log is removed");
        assert!(new.exists(), "the starting process's log is left alone");
        assert!(!h.join(PENDING).exists());
        let _ = std::fs::remove_dir_all(&h);
    }

    /// A hosted agent's `data`, `data_archive`, `logs` and `identity` are each
    /// their own mount, and a mount never goes from inside. An emptied folder
    /// that stays is not something left: the reset is whole, nothing is
    /// recorded, and the next start starts. (Stood in for here by a home that
    /// cannot be written: its folders empty and stay.)
    #[cfg(unix)]
    #[test]
    fn an_emptied_folder_that_cannot_be_removed_is_not_left() {
        if is_root() {
            return;
        }
        let h = home("mounts");
        for d in ["data/sub", "data_archive", "logs", "identity/keys"] {
            std::fs::create_dir_all(h.join(d)).expect("dir");
        }
        for f in ["data/ciris_engine.db", "data/sub/more", "data_archive/old", "logs/ciris.log", "identity/ed25519.sealed", "identity/keys/k"] {
            std::fs::write(h.join(f), b"marker-word").expect("file");
        }
        hold(&h, true);
        let cfg = cfg_at(&h);
        let c = clear_now(&cfg, "wipe", Item::WIPE);
        hold(&h, false);
        assert!(c.not_removed.is_empty(), "an empty folder was counted as left: {:?}", c.not_removed);
        assert!(!c.finishes_on_restart, "nothing is left, so nothing is recorded");
        let (whole, message) = c.said("all gone.", "wiped");
        assert!(whole);
        assert!(message.contains("contact them"), "the answer says who starts it again: {message}");
        for kept_empty in ["data", "data_archive", "logs", "identity"] {
            let dir = h.join(kept_empty);
            assert!(dir.is_dir(), "{kept_empty} is a folder that stays");
            assert!(std::fs::read_dir(&dir).expect("read").next().is_none(), "{kept_empty} still holds something");
        }
        assert!(!h.join(PENDING).exists());
        assert!(!finish_pending(&cfg, Start::NodeStart).expect("the next start starts"));
        let _ = std::fs::remove_dir_all(&h);
    }

    /// A mount INSIDE one of the folders, and a data folder that is a whole
    /// disk (root's `lost+found` in it): the folder above is then not empty
    /// and nothing in it is left. Counted as left, it kept every start from
    /// starting, like the mounts themselves. (Stood in for here by a folder
    /// whose empty subfolder cannot be removed, and by an unreadable one.)
    #[cfg(unix)]
    #[test]
    fn a_mount_inside_the_folder_and_a_disks_lost_and_found_are_not_left() {
        use std::os::unix::fs::PermissionsExt;
        if is_root() {
            return;
        }
        let h = home("nested");
        std::fs::create_dir_all(h.join("data/deep/models")).expect("nested");
        std::fs::create_dir_all(h.join("data_archive/lost+found")).expect("lost+found");
        std::fs::write(h.join("data/ciris_engine.db"), b"marker-word").expect("store");
        std::fs::write(h.join("data_archive/old"), b"marker-word").expect("archive");
        hold(&h.join("data/deep"), true);
        std::fs::set_permissions(h.join("data_archive/lost+found"), std::fs::Permissions::from_mode(0o000)).expect("chmod");
        let cfg = cfg_at(&h);
        let c = clear_now(&cfg, "reset", Item::RESET);
        assert!(c.not_removed.is_empty(), "counted as left: {:?}", c.not_removed);
        assert!(!h.join(PENDING).exists());
        assert!(!h.join("data/ciris_engine.db").exists() && !h.join("data_archive/old").exists());
        // A file that comes meanwhile beside a mount is still not missed.
        let dir = h.join("data");
        std::fs::write(dir.join("a"), b"x").expect("a");
        let written = std::cell::Cell::new(false);
        let meanwhile = |_: &Path| {
            if !written.replace(true) {
                std::fs::write(dir.join("written-meanwhile"), b"marker-word").expect("the late file");
            }
            false
        };
        let mut left = Left::default();
        clear(&dir, &meanwhile, &mut left);
        assert_eq!(left.paths.iter().collect::<Vec<_>>(), vec![&dir]);
        hold(&h.join("data/deep"), false);
        std::fs::set_permissions(h.join("data_archive/lost+found"), std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let _ = std::fs::remove_dir_all(&h);
    }

    /// A file written into a folder while it is being cleared was not in the
    /// listing: the folder is then what is left, so it is recorded and the
    /// next start finishes it. (It used to answer "all gone" with the file
    /// still there.)
    #[test]
    fn a_file_written_while_the_folder_is_cleared_is_not_missed() {
        let h = home("meanwhile");
        let dir = h.join("data");
        std::fs::create_dir_all(&dir).expect("data");
        std::fs::write(dir.join("a"), b"x").expect("a");
        let written = std::cell::Cell::new(false);
        let meanwhile = |_: &Path| {
            if !written.replace(true) {
                std::fs::write(dir.join("written-meanwhile"), b"marker-word").expect("the late file");
            }
            false
        };
        let mut left = Left::default();
        clear(&dir, &meanwhile, &mut left);
        assert_eq!(left.paths.iter().collect::<Vec<_>>(), vec![&dir], "the folder that got a file meanwhile is left");
        // The next clear takes it.
        let mut left = Left::default();
        clear(&dir, &|_| false, &mut left);
        assert!(left.paths.is_empty());
        assert!(!dir.exists());
        let _ = std::fs::remove_dir_all(&h);
    }

    /// A record that is there and cannot be read is never guessed at: a wipe
    /// read as nothing would be finished as a reset, the record removed, and
    /// the node would start with the key it was asked to destroy.
    #[cfg(unix)]
    #[test]
    fn a_record_that_cannot_be_read_stops_the_start_and_removes_nothing() {
        use std::os::unix::fs::PermissionsExt;
        if is_root() {
            return;
        }
        let h = home("unreadable");
        fill(&h);
        write_pending(
            &h,
            &Pending { kind: "wipe".into(), at: chrono::Utc::now().timestamp(), items: vec!["data".into(), "identity".into()], could_not_clear: vec![] },
        )
        .expect("record");
        let record = h.join(PENDING);
        std::fs::set_permissions(&record, std::fs::Permissions::from_mode(0o000)).expect("chmod");
        let cfg = cfg_at(&h);
        let refused = finish_pending_within(&cfg, Start::NodeStart, 1, std::time::Duration::ZERO).expect_err("a start on a guess");
        assert!(refused.to_string().contains("cannot be read"), "{refused}");
        assert!(record.exists(), "the record stays");
        assert!(h.join("data/ciris_engine.db").exists(), "nothing is removed on a guess");
        assert!(h.join("identity/ed25519.sealed").exists());
        // Readable again: the wipe is finished as a wipe.
        std::fs::set_permissions(&record, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        assert!(finish_pending(&cfg, Start::NodeStart).expect("finish"));
        assert!(!h.join("data").exists());
        assert!(!h.join("identity").exists(), "the wipe stayed a wipe");
        assert!(!record.exists());
        let _ = std::fs::remove_dir_all(&h);
    }

    /// The wiring: every entry that opens a home passes `ensure_dirs`, and
    /// that is where a waiting reset is finished, before the folders are made.
    #[test]
    fn ensure_dirs_finishes_a_waiting_reset_before_it_makes_the_folders() {
        let h = home("wired");
        fill(&h);
        write_pending(
            &h,
            &Pending { kind: "reset".into(), at: chrono::Utc::now().timestamp(), items: vec!["data".into()], could_not_clear: vec![] },
        )
        .expect("record");
        let cfg = cfg_at(&h);
        cfg.ensure_dirs().expect("start");
        assert!(!h.join("data/ciris_engine.db").exists(), "the old store was still there when the folders were made");
        assert!(h.join("data").is_dir(), "the folders are made after");
        assert!(!h.join(PENDING).exists());
        assert!(h.join("identity/ed25519.sealed").exists());
        // A home that does not exist yet has no record and is made as before.
        let fresh = h.join("fresh-home");
        cfg_at(&fresh).ensure_dirs().expect("a new home");
        assert!(fresh.join("data").is_dir());
        let _ = std::fs::remove_dir_all(&h);
    }

    /// Called before anything in the process is open (the assistant's entry
    /// points), no log is this start's: all of them go, whatever their time.
    #[test]
    fn before_anything_opens_every_log_goes() {
        let h = home("early");
        std::fs::create_dir_all(h.join("logs")).expect("logs");
        std::fs::write(h.join("logs/late.log"), b"marker-word").expect("log");
        let at = chrono::Utc::now().timestamp() - 600;
        write_pending(&h, &Pending { kind: "reset".into(), at, items: vec!["logs".into()], could_not_clear: vec![] })
            .expect("record");
        assert!(finish_pending(&cfg_at(&h), Start::BeforeAnythingOpens).expect("finish"));
        assert!(!h.join("logs").exists(), "a log written after the reset stayed");
        assert!(!h.join(PENDING).exists());
        let _ = std::fs::remove_dir_all(&h);
    }

    /// The person's data outside `data/`: the assistant's other database
    /// folders, the store from before 0.6 and its note, the setup session.
    #[test]
    fn a_reset_also_removes_the_data_kept_outside_the_data_folder() {
        let h = home("outside");
        fill(&h);
        for d in ["databases", "data_archive", "archive/mesh-v1-20261101/data"] {
            std::fs::create_dir_all(h.join(d)).expect("dir");
        }
        for f in ["databases/ciris.db", "data_archive/old", "archive/mesh-v1-20261101/data/store.db", "prior_mesh.json", ".device_auth_session.json", "calls_over.json"] {
            std::fs::write(h.join(f), b"marker-word").expect("file");
        }
        // What a reset must never touch.
        for f in ["HUMANITY_ACCORD_HALT", "HUMANITY_ACCORD_RELEASES.jsonl", "operator.toml", "setup_options.json"] {
            std::fs::write(h.join(f), b"kept").expect("file");
        }
        let c = clear_now(&cfg_at(&h), "reset", Item::RESET);
        assert!(c.not_removed.is_empty(), "{:?}", c.not_removed);
        for gone in ["databases", "data_archive", "archive", "prior_mesh.json", ".device_auth_session.json", "calls_over.json"] {
            assert!(!h.join(gone).exists(), "{gone} is still there");
        }
        for kept in ["HUMANITY_ACCORD_HALT", "HUMANITY_ACCORD_RELEASES.jsonl", "operator.toml", "setup_options.json", "install.json"] {
            assert!(h.join(kept).exists(), "{kept} went with a reset");
        }
        let _ = std::fs::remove_dir_all(&h);
    }

    /// The record holds fixed names. A name that is not one of them, a path
    /// among them, is nothing: no file is touched for it.
    #[test]
    fn the_record_names_only_fixed_items_and_never_a_path() {
        let h = home("names");
        let outside = home("names-outside");
        std::fs::write(outside.join("precious"), b"x").expect("outside");
        std::fs::create_dir_all(h.join("identity")).expect("identity");
        std::fs::write(h.join("identity/key"), b"k").expect("key");
        let record = serde_json::json!({
            "kind": "reset",
            "at": chrono::Utc::now().timestamp(),
            "items": [outside.to_string_lossy(), "../", "identity/key", "/", "nonsense"],
        });
        std::fs::write(h.join(PENDING), record.to_string()).expect("record");
        finish_pending(&cfg_at(&h), Start::NodeStart).expect("finish");
        assert!(outside.join("precious").exists(), "a path in the record was used");
        assert!(h.join("identity/key").exists(), "a name that is no item removed a key");
        assert!(!h.join(PENDING).exists());
        assert_eq!(Item::named("identity"), Some(Item::Identity));
        assert_eq!(Item::named("identity/key"), None);
        let _ = std::fs::remove_dir_all(&h);
        let _ = std::fs::remove_dir_all(&outside);
    }

    /// A record that cannot be read is finished as a RESET: the data goes (a
    /// reset and a wipe both remove it) and no key is destroyed on a guess.
    #[test]
    fn an_unreadable_record_is_a_reset_and_destroys_no_key() {
        let h = home("garbled");
        fill(&h);
        std::fs::write(h.join(PENDING), b"{ not json").expect("record");
        finish_pending(&cfg_at(&h), Start::NodeStart).expect("finish");
        assert!(!h.join("data").exists());
        assert!(!h.join(".env").exists());
        assert!(h.join("identity/ed25519.sealed").exists());
        assert!(!h.join(PENDING).exists());
        let _ = std::fs::remove_dir_all(&h);
    }

    /// A link is removed as a link: what it points at, outside the home, stays.
    #[cfg(unix)]
    #[test]
    fn a_link_in_the_data_folder_is_never_followed() {
        let h = home("link");
        let outside = home("link-outside");
        std::fs::write(outside.join("precious"), b"x").expect("outside");
        std::fs::create_dir_all(h.join("data")).expect("data");
        std::os::unix::fs::symlink(&outside, h.join("data/elsewhere")).expect("link");
        let c = clear_now(&cfg_at(&h), "reset", Item::RESET);
        assert!(c.not_removed.is_empty(), "{:?}", c.not_removed);
        assert!(!h.join("data").exists());
        assert!(outside.join("precious").exists(), "the reset followed a link out of the home");
        let _ = std::fs::remove_dir_all(&h);
        let _ = std::fs::remove_dir_all(&outside);
    }

    /// A wipe removes the legacy key store only when it is this home's. A node
    /// whose home is elsewhere must never delete the default install's keys.
    #[test]
    fn a_wipe_leaves_another_installs_legacy_key_store_alone() {
        let base = home("legacy");
        let (mine, other) = (base.join("mine"), base.join("other"));
        std::fs::create_dir_all(mine.join("keys")).expect("mine");
        std::fs::create_dir_all(other.join("keys")).expect("other");
        assert!(legacy_store_is_this_homes(&mine.join("keys"), &mine), "this home's own legacy store");
        assert!(!legacy_store_is_this_homes(&other.join("keys"), &mine), "another install's store");
        // A home reached through a symlink is still the same home.
        #[cfg(unix)]
        {
            let link = base.join("link");
            let _ = std::os::unix::fs::symlink(&mine, &link);
            assert!(legacy_store_is_this_homes(&mine.join("keys"), &link));
        }
        // The wipe's own path for it: none, when the store is another home's.
        let legacy = crate::identity::legacy_keys_dir();
        let cfg = cfg_at(&mine);
        if !legacy_store_is_this_homes(&legacy, &mine) {
            assert_eq!(Item::LegacyKeys.path(&cfg), None);
        }
        let _ = std::fs::remove_dir_all(&base);
    }
}
