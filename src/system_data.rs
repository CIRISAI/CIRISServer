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
//! A person reads **Start over** for `reset-account` and **Erase everything**
//! for `wipe-signing-key` (the owner's names, 2026-12-22): no sentence a
//! person reads here says "reset" or "wipe"; routes, ids, features and the
//! record keep them. Both end the owner's bindings of this node before
//! anything is removed, and remove nothing when that fails for any reason but
//! the owner's key not being on this device (CIRISServer#1092,
//! [`crate::owner_binding_ends`], [`FEATURE_RESET_ENDS_OWNERSHIP`]). The agent
//! that runs here is ended in the same act, or the answer says why not.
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
use crate::owner_binding_ends::AgentEnds;

#[derive(Clone)]
struct SystemDataState {
    engine: Arc<Engine>,
    cfg: ServerConfig,
    /// An AI assistant is folded onto this node.
    agent_attached: bool,
    /// The rooms lane: it holds the key a device added later signs with.
    rooms: Option<crate::rooms::RoomsHost>,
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
        return Err(crate::auth::refusal::owner_gate::missing_bearer());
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
            "erasing this device's data or its key is the owner's own act and is never \
             delegatable — a delegated session cannot do it, whatever its grant permits",
        )),
        Ok(Some(_)) => Err(crate::auth::refusal::owner_gate::not_owner(
            "only the device's owner can erase its data",
        )),
        Ok(None) => Err(crate::auth::refusal::owner_gate::invalid_session()),
        Err(e) => Err(crate::auth::refusal::owner_gate::store_unavailable(e)),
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
    /// CIRISServer#1092: the signed ends of the owner's bindings, IN the
    /// record, so the one atomic write that commits the act also commits
    /// them: a start that finishes the act moves them to
    /// [`crate::owner_binding_ends::FILE`] before it removes the record. A
    /// stop at any point therefore leaves either nothing done (no record) or
    /// the whole act with its ends.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    ends: Vec<crate::owner_binding_ends::Ends>,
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
    let mut ends = Vec::new();
    if let Some(earlier) = earlier {
        if earlier.kind == "wipe" {
            kind = "wipe".to_owned();
        }
        // The ends the record carries are kept: they leave only through the
        // start that finishes the act.
        ends = earlier.ends;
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
        ends,
    };
    match write_pending(&cfg.home, &record) {
        Ok(()) => Cleared { not_removed, finishes_on_restart: true, record_error: None },
        Err(e) => Cleared { not_removed, finishes_on_restart: false, record_error: Some(e.to_string()) },
    }
}

/// Everything went, and the store is open until this process ends, 800 ms after the
/// answer. Persist's own store makes its folder again for a file it begins in that time
/// (`files/system.rs`, `make_folder`), and the next start would open what is in it. So
/// the record stays and names the store's folder alone: the next start clears it once
/// more, before anything opens it, and nothing that belongs to that start. Where the
/// shorter record can't be written the whole one stands, and clears what it names.
fn the_store_once_more(home: &Path, kind: &str) {
    let record = Pending {
        kind: kind.to_owned(),
        at: chrono::Utc::now().timestamp(),
        items: vec![Item::Data.name().to_owned()],
        could_not_clear: Vec::new(),
        ends: Vec::new(),
    };
    if let Err(e) = write_pending(home, &record) {
        tracing::warn!(error = %e, "the next start goes over everything that was erased once more, not over the store alone");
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
                ends: Vec::new(),
            },
            false,
        ),
    }))
}

/// The name a person reads for a recorded act: `reset` is **Start over**,
/// `wipe` is **Erase everything** (the owner's names, 2026-12-22; routes, ids
/// and the record keep `reset` and `wipe`).
fn act_name(kind: &str) -> &'static str {
    if kind == "wipe" {
        "Erase everything"
    } else {
        "Start over"
    }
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
            "Start over or Erase everything of {} may be waiting to be finished, and its record {} cannot be read ({e}). \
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
        let said = "the record of a waiting Start over or Erase everything did not read. It is finished as Start over: \
                    the data goes and the device's key is KEPT. If Erase everything was waiting, the key has NOT been \
                    destroyed: choose Erase everything again.";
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
            "{} of this CIRIS home was asked for and is not finished: {} path(s) under {} are in use and \
             could not be removed ({}). Close every CIRIS window, or restart the computer, \
             and start CIRIS again. It does not open the old data.",
            act_name(&pending.kind),
            blocking.paths.len(),
            cfg.home.display(),
            left.join(", "),
        );
    }
    // CIRISServer#1092: the ends the record carries go to their own file
    // BEFORE the record goes; a start that cannot keep them does not remove
    // the record, so the next one tries again.
    for e in &pending.ends {
        crate::owner_binding_ends::save(&cfg.home, e).map_err(|err| {
            anyhow::anyhow!(
                "{} of this CIRIS home is finished but the end of its owner's ownership could not be kept ({err}); \
                 CIRIS does not start until it can be, or the device would show as theirs again",
                act_name(&pending.kind)
            )
        })?;
    }
    std::fs::remove_file(cfg.home.join(PENDING)).or_else(|e| {
        if e.kind() == std::io::ErrorKind::NotFound { Ok(()) } else { Err(e) }
    }).map_err(|e| {
        anyhow::anyhow!(
            "{} of this CIRIS home is finished but its record {} could not be removed ({e}); \
             CIRIS does not start, because the next start would clear the new data",
            act_name(&pending.kind),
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
    /// How long the act may wait for a link to take the ends ([`tell_for`]).
    #[serde(default)]
    wait_secs: Option<u64>,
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
        wait_secs: None,
    });
    if !req.confirm {
        return err(
            StatusCode::BAD_REQUEST,
            "confirmation required: set confirm=true",
        );
    }

    let (cleared, ownership, not_connected) = match end_ownership_then_clear(&st, "reset", Item::RESET, tell_for(req.wait_secs)).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    tracing::warn!(
        wiped = "data-only",
        not_removed = cleared.not_removed.len(),
        finishes_on_restart = cleared.finishes_on_restart,
        ownership = ownership.word(),
        "DATA RESET (Start over) — store, config, the assistant's .env and the logs cleared; signing keys PRESERVED"
    );
    let (success, message) = cleared.said(
        "Your data on this device was erased and its key was kept.",
        "Your data on this device was erased and its key was kept",
    );
    exit_after_response("data-only reset");
    answer(
        json!({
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
            // owner's key is not on this device: the binding stands and
            // the node may read as the same person's again).
            "ownership": ownership.word(),
            "owner_bindings_ended": ownership.count(),
            // Contacts there was no link to when the ownership ended (`null`
            // where it was not ended). It does not say the others have taken it:
            // nobody can know that.
            "contacts_not_connected": not_connected,
            "ownership_not_ended": ownership.not_ended(),
            "process_ends": PROCESS_ENDS,
        }),
        ownership.agent(false),
    )
}

/// The answer of both acts: `data`, and what became of the agent that ran here
/// (`agent`: `ended`, `runs_elsewhere` or `not_ended`; absent where none did).
fn answer(mut data: serde_json::Value, agent: serde_json::Map<String, serde_json::Value>) -> Response {
    if let Some(said) = data.as_object_mut() {
        said.extend(agent);
    }
    (StatusCode::OK, Json(json!({ "data": data }))).into_response()
}

/// The feature word (`features` of `GET /v1/federation/conformance`) of a node
/// whose Start over and Erase everything end the owner's bindings of the
/// node before anything is removed, keep the ends for the next start, and
/// refuse (removing nothing) when the ending fails for any reason but the
/// owner's key not being on this device (CIRISServer#1092). The app reads it
/// before the press, to say the device can be claimed again in setup.
/// Named only with the whole of it wired; a test ties the word to the code
/// (`the_ownership_feature_is_named_only_with_the_ending_wired`).
pub const FEATURE_RESET_ENDS_OWNERSHIP: &str = "node:reset-ends-ownership";

/// How long an act waits, once its ends are in the store and before anything is
/// removed, for a link to take them. Whoever is not told goes on seeing the
/// device as the person's: after Erase everything the node is a stranger with a
/// new key and cannot bring them later (CC 6.1.9).
const TELL_FOR: std::time::Duration = std::time::Duration::from_secs(3);
/// The most the app may ask for: it gives a silent node 10 s on a phone.
const TELL_FOR_AT_MOST: std::time::Duration = std::time::Duration::from_secs(10);

/// `wait_secs` of either request.
fn tell_for(asked: Option<u64>) -> std::time::Duration {
    asked.map_or(TELL_FOR, |s| std::time::Duration::from_secs(s).min(TELL_FOR_AT_MOST))
}

/// CIRISServer#1092, for both acts: end the owner's bindings of this node
/// (signed BEFORE anything is removed), then write the record that finishes
/// the act at the next start (so a stop from here on still ends as the whole
/// act), then keep the ends and put them in the store, then clear.
///
/// The ending failing for any reason but the owner's key not being on this
/// device refuses the act and removes NOTHING: erasing and leaving the
/// ownership standing is never done. With the key elsewhere (a hosted node)
/// the act goes on and its answer says the ownership was not ended.
async fn end_ownership_then_clear(
    st: &SystemDataState,
    kind: &str,
    items: &[Item],
    tell_for: std::time::Duration,
) -> Result<(Cleared, ResetOwnership, Option<usize>), Response> {
    // The gateways forget this device while it can still say who it is: else a
    // phone that was given away would go on being woken (0.7.12).
    if let Some(rooms) = &st.rooms {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(3), rooms.stop_being_woken()).await;
    }
    // While it is still theirs: what the same person needs to find their other
    // devices, if they take this one back (#1161). Erase everything keeps no keys,
    // so nobody could open it.
    if kind != "wipe" {
        if let Ok(node) = crate::node_key::this_node_id(&st.engine).await {
            crate::own_devices_again::leave(&st.engine, &st.cfg.identity_dir, crate::user_seed_dir(&st.cfg), &node).await;
        }
    }
    let ownership = end_ownership_for_reset(&st.engine, &st.cfg, st.rooms.as_ref()).await;
    if let ResetOwnership::Failed(why) = &ownership {
        return Err(crate::auth::refusal::refuse_detail(
            StatusCode::CONFLICT,
            "system_data.ownership_end_failed",
            "Nothing was erased. This device could not end your ownership of it, and erasing it now would leave it showing as yours. Try again. If it keeps failing, this device's log says why.",
            why,
        ));
    }
    // The node's first, then those of the agent that runs here.
    let ended = ownership.ends();
    let refuse_kept = |why: String| {
        crate::auth::refusal::refuse_detail(
            StatusCode::CONFLICT,
            "system_data.ownership_end_failed",
            "Nothing was erased. This device could not end your ownership of it, and erasing it now would leave it showing as yours. Try again. If it keeps failing, this device's log says why.",
            why,
        )
    };
    // THE COMMIT: one atomic write of the record that finishes the act at the
    // next start, with the ends inside it. Before it nothing is removed and
    // nothing is ended (a stop leaves the device as it was); after it a stop
    // leaves the whole act owed, ends included.
    let earlier = match read_pending(&st.cfg.home) {
        Ok(e) => e.map(|(record, _)| record),
        Err(e) if !ended.is_empty() => {
            return Err(refuse_kept(format!("an earlier record of an unfinished act cannot be read: {e}")))
        }
        // As before #1092: an unreadable earlier record is left to the start.
        Err(_) => None,
    };
    let had_record = earlier.is_some();
    let mut record = earlier.unwrap_or(Pending {
        kind: kind.to_owned(),
        at: chrono::Utc::now().timestamp(),
        items: Vec::new(),
        could_not_clear: Vec::new(),
        ends: Vec::new(),
    });
    if kind == "wipe" {
        record.kind = "wipe".to_owned();
    }
    record.at = chrono::Utc::now().timestamp();
    for i in items {
        if !record.items.iter().any(|n| n == i.name()) {
            record.items.push(i.name().to_owned());
        }
    }
    record.ends.extend(ended.iter().cloned());
    let committed = write_pending(&st.cfg.home, &record);
    if let Err(e) = &committed {
        if !ended.is_empty() {
            return Err(refuse_kept(format!("the record that commits the act could not be written: {e}")));
        }
    }
    // The ends, also where the start reads them; the record still carries
    // them if this does not land.
    let mut ends_kept = true;
    let mut not_connected = None;
    let mut somebody = false;
    for e in &ended {
        if let Err(err) = crate::owner_binding_ends::save(&st.cfg.home, e) {
            tracing::warn!(error = %err, "the signed ends are kept in the record only; the next start moves them");
            ends_kept = false;
        }
        crate::owner_binding_ends::note_ended(e);
        crate::owner_binding_ends::put_all(&st.engine, e).await;
        let linked = crate::mesh_runtime::current().map(|m| m.attributed_peers()).unwrap_or_default();
        let reach = crate::owner_binding_ends::reach(&st.engine, e, &linked).await;
        somebody |= reach.somebody;
        not_connected = not_connected.max(Some(reach.contacts_not_connected));
    }
    // In their private rooms too: left standing there, the device would get
    // nothing in a room its next owner is in as well (#1167). It is told to the
    // rooms' members, so none of it goes into the file the next owner finds.
    if let (Some(rooms), ResetOwnership::Ended { node, .. }) = (&st.rooms, &ownership) {
        match rooms.not_my_device_in_rooms(&node.owner, &node.node, node.at_ms).await {
            Ok(n) => somebody |= n > 0 && crate::mesh_runtime::current().is_some_and(|m| !m.attributed_peers().is_empty()),
            Err(e) => tracing::warn!(why = %e, "what was said of this device in its owner's rooms could not be taken back here; their other devices do it"),
        }
    }
    // Nobody can say who has TAKEN a row, only who a link stands to: with
    // somebody there the act waits for as long as a row takes to leave, with
    // nobody there it does not.
    if let Some(contacts_not_connected) = not_connected {
        tracing::info!(somebody, contacts_not_connected,
            waits_ms = if somebody { tell_for.as_millis() as u64 } else { 0 }, "the ends of the ownership leave before anything is removed");
        if somebody {
            tokio::time::sleep(tell_for).await;
        }
    }
    let mut cleared = clear_now(&st.cfg, kind, items);
    // The record written above is ours: with nothing left, and the ends in
    // their file, it has only the store's last moments to finish.
    if !had_record && committed.is_ok() && ends_kept && cleared.not_removed.is_empty() {
        the_store_once_more(&st.cfg.home, kind);
        cleared.finishes_on_restart = false;
    }
    Ok((cleared, ownership, not_connected))
}

/// What Start over or Erase everything did about the owner's bindings of
/// this node (CIRISServer#1092).
enum ResetOwnership {
    /// The node read no owner.
    Unowned,
    /// The owner's bindings were ended; the signed ends, and what became of the
    /// agent that runs here.
    Ended {
        node: crate::owner_binding_ends::Ends,
        agent: AgentEnds,
    },
    /// The owner's key is not on this device (no person key here, or one
    /// that is not the owner's): the act goes on, the ownership stands.
    KeyNotHere(String),
    /// Anything else failed: the act is refused and nothing is removed.
    Failed(String),
}

impl ResetOwnership {
    fn word(&self) -> &'static str {
        match self {
            Self::Unowned => "unowned",
            Self::Ended { .. } => "ended",
            Self::KeyNotHere(_) | Self::Failed(_) => "not_ended",
        }
    }
    fn count(&self) -> usize {
        match self {
            Self::Ended { node, .. } => node.bindings.len(),
            _ => 0,
        }
    }
    /// Every end signed, one entry for each key.
    fn ends(&self) -> Vec<crate::owner_binding_ends::Ends> {
        match self {
            Self::Ended { node, agent: AgentEnds::Ended(agent) } => vec![node.clone(), agent.clone()],
            Self::Ended { node, .. } => vec![node.clone()],
            _ => Vec::new(),
        }
    }
    /// What the answer says of the agent that ran here. Empty where none of the
    /// owner's did. `wiped`: its key went too.
    fn agent(&self, wiped: bool) -> serde_json::Map<String, serde_json::Value> {
        let mut said = serde_json::Map::new();
        let Self::Ended { agent, .. } = self else { return said };
        let word = match agent {
            AgentEnds::Nobody => return said,
            AgentEnds::Ended(_) => "ended",
            AgentEnds::RunsElsewhere => "runs_elsewhere",
            AgentEnds::NotEnded(_) => "not_ended",
        };
        said.insert("agent".to_owned(), word.into());
        let (reason_id, text, detail) = match agent {
            AgentEnds::RunsElsewhere if !wiped => (
                "system_data.agent_runs_elsewhere", "Your AI assistant began on this device and also runs on your other devices. It stays yours there, and its identity stays on this device. Before you give this device to somebody else, choose Erase everything.",
                None,
            ),
            AgentEnds::NotEnded(why) => (
                "system_data.agent_not_ended", "Your data here was erased, but this device could not be taken out of the devices your AI assistant runs on. To do that, open CIRIS on another device of yours.",
                Some(why),
            ),
            _ => return said,
        };
        let mut why = json!({ "error": text, "reason_id": reason_id });
        if let Some(detail) = detail {
            tracing::warn!(reason_id, detail = %detail, "the agent of this home was NOT ended");
            why["detail"] = detail.as_str().into();
        }
        said.insert("agent_not_ended".to_owned(), why);
        said
    }
    fn not_ended(&self) -> serde_json::Value {
        match self {
            Self::KeyNotHere(why) | Self::Failed(why) => {
                tracing::warn!(reason_id = "system_data.ownership_not_ended", detail = %why, "the owner's binding was NOT ended");
                json!({
                    "error": "Your data here was erased, but your ownership of this device could not be ended, because your key isn't on it. Until you end it, this device may still show as yours. To end it, open CIRIS on a device that has your key, go to Me, then My devices, and release this device.",
                    "reason_id": "system_data.ownership_not_ended",
                    "detail": why,
                })
            }
            _ => serde_json::Value::Null,
        }
    }
}

/// Sign the end of every owner binding of this node with the owner's own key,
/// opened for this act (`owner_signer_capsule::for_owned_node_in`, which
/// checks it is the node's owner's). A device added later never holds that key
/// and signs with its own, as its person ([`end_as_an_added_device`]). A device
/// with neither is [`ResetOwnership::KeyNotHere`]; any other failure (the node's
/// id, the owner reading, a key that is here and will not open, the signing) is
/// [`ResetOwnership::Failed`].
async fn end_ownership_for_reset(engine: &Arc<Engine>, cfg: &ServerConfig, rooms: Option<&crate::rooms::RoomsHost>) -> ResetOwnership {
    use crate::owner_signer_capsule::CapsuleRefusal;
    let node = match crate::node_key::this_node_id(engine).await {
        Ok(n) => n,
        Err(e) => return ResetOwnership::Failed(format!("this node's key id: {e:#}")),
    };
    let owner = match crate::auth::ownership::node_owner(engine, &node).await {
        Ok(None) => return ResetOwnership::Unowned,
        Ok(Some(o)) => o,
        Err(e) => return ResetOwnership::Failed(format!("the owner reading: {e}")),
    };
    let capsule = match crate::owner_signer_capsule::for_owned_node_in(engine, &node, crate::user_seed_dir(cfg)).await {
        Ok(c) => c,
        Err(e @ (CapsuleRefusal::NoFedIdentity | CapsuleRefusal::NotTheOwner)) => {
            return end_as_an_added_device(engine, rooms, &owner, &node, &format!("the owner's key: {e}")).await
        }
        Err(e) => return ResetOwnership::Failed(format!("the owner's key: {e}")),
    };
    end_ownership_with_pen(engine, capsule.local_signer(), &node).await
}

/// The same on a device added later: its own key is a key of the person's, and
/// what it signs is the person's word. `why`: why the person's own key does not
/// sign. Until 0.7.10 such a device ended nothing, and it, and the agent that ran
/// on it, stayed on the person's other devices as if they were still there.
///
/// Nothing here refuses the act: it went on without an end before there was one.
async fn end_as_an_added_device(
    engine: &Engine,
    rooms: Option<&crate::rooms::RoomsHost>,
    owner: &str,
    node: &str,
    why: &str,
) -> ResetOwnership {
    let Some(rooms) = rooms else { return ResetOwnership::KeyNotHere(why.to_owned()) };
    match rooms.seated_device_pen(owner).await {
        Ok(Some(pen)) => match end_ownership_with_pen(engine, pen.signer(), node).await {
            ResetOwnership::Failed(e) => ResetOwnership::KeyNotHere(format!("{why}; with this device's own key: {e}")),
            ended => ended,
        },
        Ok(None) => ResetOwnership::KeyNotHere(format!("{why}; and this device has no key of its own that speaks for them")),
        Err(e) => ResetOwnership::KeyNotHere(format!("{why}; this device's own key: {e:?}")),
    }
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
                "the owner's bindings of this node are ENDED (signed by the owner); it stays unclaimed until somebody claims it");
            let agent = crate::owner_binding_ends::sign_agent_ends(engine, owner_signer, node).await;
            if let AgentEnds::Ended(e) = &agent {
                tracing::warn!(agent = %e.node, owner = %e.owner, ends = e.statements.len(),
                    "the agent of this home is ENDED with it (signed by the owner): it is nobody's until somebody claims the device");
            }
            ResetOwnership::Ended { node: ends, agent }
        }
        Ok(None) => ResetOwnership::Unowned,
        Err(e) => ResetOwnership::Failed(e),
    }
}

/// `process_ends` in both answers: the process this node runs in ends right
/// after them ([`exit_after_response`]). On a phone that process is the app: it
/// closes, and says so first instead of looking like a crash (CIRISServer#1144).
const PROCESS_ENDS: bool = true;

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
    /// How long the act may wait for a link to take the ends ([`tell_for`]).
    #[serde(default)]
    wait_secs: Option<u64>,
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
            wait_secs: None,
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

    // CIRISServer#1092: the ownership ends first, with the key that is about
    // to be destroyed; the ends leave by the mesh now and by the kept file at
    // the next start.
    let (cleared, ownership, not_connected) = match end_ownership_then_clear(&st, "wipe", Item::WIPE, tell_for(req.wait_secs)).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    tracing::warn!(
        wiped = "data+keys",
        not_removed = cleared.not_removed.len(),
        finishes_on_restart = cleared.finishes_on_restart,
        ownership = ownership.word(),
        "IDENTITY WIPE (Erase everything) — data + signing keys destroyed; fresh identity on restart"
    );
    let places = not_removed_places(&st.cfg, st.agent_attached);
    // "All" only when nothing the node knows of stays behind.
    let (all, short) = if places.is_empty() {
        (
            "All CIRIS data on this device was erased, your key included. It can't be recovered.",
            "All CIRIS data on this device was erased, your key included",
        )
    } else {
        (
            "CIRIS data on this device was erased, your key included. Some things are still here.",
            "CIRIS data on this device was erased, your key included, and some things are still here",
        )
    };
    let (success, message) = cleared.said(all, short);
    exit_after_response("data+keys");
    answer(
        json!({
            "success": success,
            "message": message,
            "signing_key_destroyed": true,
            // Kept for one release: clients before the wallet removal
            // read it (as optional).
            "wallet_access_destroyed": true,
            "not_removed": cleared.not_removed,
            "finishes_on_restart": cleared.finishes_on_restart,
            "ownership": ownership.word(),
            "owner_bindings_ended": ownership.count(),
            // Contacts there was no link to when the ownership ended (`null`
            // where it was not ended). It does not say the others have taken it:
            // nobody can know that.
            "contacts_not_connected": not_connected,
            "ownership_not_ended": ownership.not_ended(),
            "process_ends": PROCESS_ENDS,
            // What Erase everything does NOT reach and is really on this
            // device, by id (the app says each in the person's language;
            // CIRISServer#1092). Not the same as `not_removed` (files in
            // use, removed at the next start): these stay. The node does
            // not reach outside its own home or into the assistant's
            // files; the assistant removes its own.
            "not_removed_places": places.iter().map(|id| json!({ "id": id })).collect::<Vec<_>>(),
        }),
        ownership.agent(true),
    )
}

/// What Erase everything leaves on this device, by id, listing
/// only what is really there (CIRISServer#1092). The assistant (CIRISAgent)
/// keeps these outside the node's reach, or as its own files:
///
/// | id | where |
/// |---|---|
/// | `imported_skills` | `~/ciris/adapters` (`skill_import/converter.py`, `_USER_ADAPTERS_DIR`); `~/.ciris/adapters` from older assistants |
/// | `skill_drafts` | `~/.ciris/skill_drafts` (`skill_import/builder.py`, `_DRAFTS_DIR`) |
/// | `assistant_signing_secret` | `~/ciris/secrets` on a desktop (`path_resolution::get_secrets_home`): the gateway secret that signs the assistant's sessions. Listed only when it is outside this home (inside it, Erase everything removes it) |
/// | `assistant_debug_recording` | `~/.ciris/llm_capture.jsonl` (`llm_bus.py`, only with its debug capture on): prompts and answers, so it can hold what a person said |
/// | `assistant_folder_not_checked` | an assistant in a process of its own: its working directory cannot be named from here, and may hold a key |
/// | `assistant_keys` | `.ciris_keys` in the assistant's working directory (`essential.py` `secrets_key_path`, relative): the secrets master key. Seen from the process the node runs in (the same process when the assistant hosts the node). Listed only outside this home |
///
/// A key or secret has its own id, never folded into another.
fn not_removed_places(cfg: &ServerConfig, agent_attached: bool) -> Vec<&'static str> {
    let user_home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from);
    let cwd = std::env::current_dir().ok();
    let mut out = places_left(&cfg.home, user_home.as_deref(), cwd.as_deref());
    // An assistant in a process of its own has a working directory this node
    // cannot name. Said, so an empty list never reads as "nothing left".
    if agent_attached && !assistant_shares_this_process() {
        out.push("assistant_folder_not_checked");
    }
    out
}

/// Does the attached AI assistant run in this very process (it imports the
/// node), so that its working directory is this one's? Its engine is then
/// among the interpreter's loaded modules.
fn assistant_shares_this_process() -> bool {
    #[cfg(feature = "python")]
    {
        crate::py_adapter::assistant_is_loaded_here()
    }
    #[cfg(not(feature = "python"))]
    {
        false
    }
}

/// The ids of [`not_removed_places`] for a home, the user's own folder and the
/// working directory.
fn places_left(home: &Path, user_home: Option<&Path>, cwd: Option<&Path>) -> Vec<&'static str> {
    let resolve = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let home = resolve(home);
    let there = |p: &Path| {
        std::fs::read_dir(p).is_ok_and(|mut d| d.next().is_some()) || std::fs::metadata(p).is_ok_and(|m| m.is_file())
    };
    let outside_home = |p: &Path| !resolve(p).starts_with(&home);
    let mut out = Vec::new();
    if let Some(u) = user_home {
        if [u.join("ciris/adapters"), u.join(".ciris/adapters")].iter().any(|p| there(p)) {
            out.push("imported_skills");
        }
        if there(&u.join(".ciris/skill_drafts")) {
            out.push("skill_drafts");
        }
        // Written only where someone switched the assistant's capture on.
        if there(&u.join(".ciris/llm_capture.jsonl")) {
            out.push("assistant_debug_recording");
        }
        let secrets = u.join("ciris/secrets");
        if there(&secrets) && outside_home(&secrets) {
            out.push("assistant_signing_secret");
        }
    }
    if let Some(c) = cwd {
        let keys = c.join(".ciris_keys");
        if there(&keys) && outside_home(&keys) {
            out.push("assistant_keys");
        }
    }
    out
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
pub fn router(engine: Arc<Engine>, cfg: ServerConfig, agent_attached: bool, rooms: Option<crate::rooms::RoomsHost>) -> axum::Router {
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
    r.with_state(SystemDataState { engine, cfg, agent_attached, rooms })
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
    fn the_wait_before_erasing_is_short_and_has_an_end() {
        let asked = |b: &str| tell_for(serde_json::from_str::<ResetAccountRequest>(b).expect("a request").wait_secs).as_secs();
        assert_eq!(asked(r#"{"confirm":true}"#), 3, "app 0.8.2 names no time");
        assert_eq!((asked(r#"{"wait_secs":0}"#), asked(r#"{"wait_secs":8}"#), asked(r#"{"wait_secs":600}"#)), (0, 8, 10));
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

    /// CIRISServer#1092: the ends of the owner's bindings stay in the home
    /// through Start over (they keep the device unclaimed at the next start)
    /// and through Erase everything (the key they are about is gone, so the
    /// next start is how they still leave this device; public signed rows).
    #[test]
    fn both_acts_keep_the_owners_binding_ends() {
        let h = home("ends");
        fill(&h);
        std::fs::write(h.join(crate::owner_binding_ends::FILE), b"{}").expect("ends");
        let cfg = cfg_at(&h);
        let c = clear_now(&cfg, "reset", Item::RESET);
        assert!(c.not_removed.is_empty(), "{:?}", c.not_removed);
        assert!(h.join(crate::owner_binding_ends::FILE).exists(), "a reset removed the ends it signed");
        let c = clear_now(&cfg, "wipe", Item::WIPE);
        assert!(c.not_removed.is_empty(), "{:?}", c.not_removed);
        assert!(
            h.join(crate::owner_binding_ends::FILE).exists(),
            "Erase everything removed the ends: the key they are about is gone, so the file is how they still leave"
        );
        let _ = std::fs::remove_dir_all(&h);
    }

    fn sample_ends() -> crate::owner_binding_ends::Ends {
        crate::owner_binding_ends::Ends {
            node: "urn:node-alice".into(),
            owner: "urn:alice".into(),
            bindings: vec!["ab".repeat(32)],
            statements: vec!["cd".repeat(8)],
            past: Vec::new(),
            owner_key_record: None,
            at_ms: 1,
        }
    }

    fn committed(h: &Path, kind: &str, items: &[Item]) {
        write_pending(
            h,
            &Pending {
                kind: kind.to_owned(),
                at: chrono::Utc::now().timestamp() - 10,
                items: items.iter().map(|i| i.name().to_owned()).collect(),
                could_not_clear: Vec::new(),
                ends: vec![sample_ends()],
            },
        )
        .expect("the record that commits the act");
    }

    /// CIRISServer#1092, a stop at each point of Start over. The route signs
    /// the ends (nothing on disk), COMMITS them inside the record (one atomic
    /// write), writes the ends file, puts them, clears, and removes its
    /// record. Whatever the stop, the next start either finds nothing done or
    /// finishes the whole act and keeps the ends.
    #[test]
    fn a_stop_at_any_point_of_start_over_leaves_nothing_done_or_all_of_it_with_the_ends() {
        let ends_file = crate::owner_binding_ends::FILE;
        // (0) Stopped before the commit: nothing was done, nothing is ended.
        let h = home("stop-0");
        fill(&h);
        assert!(!finish_pending(&cfg_at(&h), Start::NodeStart).expect("finish"), "nothing to finish");
        assert!(h.join("data/ciris_engine.db").exists() && !h.join(ends_file).exists());
        let _ = std::fs::remove_dir_all(&h);

        // (1) Stopped right after the commit: the ends are only in the record.
        let h = home("stop-1");
        fill(&h);
        committed(&h, "reset", Item::RESET);
        assert!(finish_pending(&cfg_at(&h), Start::NodeStart).expect("finish"));
        assert!(!h.join("data").exists(), "the store from before was not cleared");
        assert!(h.join("identity/ed25519.sealed").exists(), "Start over keeps the device's key");
        assert_eq!(crate::owner_binding_ends::load(&h).expect("ends"), vec![sample_ends()], "the ends were lost");
        assert!(!h.join(PENDING).exists());
        let _ = std::fs::remove_dir_all(&h);

        // (2) Stopped after the ends file too: one entry, not two.
        let h = home("stop-2");
        fill(&h);
        committed(&h, "reset", Item::RESET);
        crate::owner_binding_ends::save(&h, &sample_ends()).expect("ends file");
        assert!(finish_pending(&cfg_at(&h), Start::NodeStart).expect("finish"));
        assert!(!h.join("data").exists());
        assert_eq!(crate::owner_binding_ends::load(&h).expect("ends"), vec![sample_ends()]);
        let _ = std::fs::remove_dir_all(&h);

        // (3) Stopped after the clear, before the record was removed.
        let h = home("stop-3");
        fill(&h);
        committed(&h, "reset", Item::RESET);
        let _ = clear_now(&cfg_at(&h), "reset", Item::RESET);
        assert!(!h.join("data").exists());
        assert!(finish_pending(&cfg_at(&h), Start::NodeStart).expect("finish"));
        assert_eq!(crate::owner_binding_ends::load(&h).expect("ends"), vec![sample_ends()]);
        assert!(!h.join(PENDING).exists());
        let _ = std::fs::remove_dir_all(&h);
    }

    /// CIRISServer#1189: with Persist's own store the older file stays beside the
    /// store's folder until the move is over. Stopped with only one of the two deleted,
    /// whichever it is, the next start deletes the other before anything opens a store,
    /// so an old file is never moved over again; and while it can't, it doesn't start.
    #[test]
    fn a_store_half_moved_and_half_deleted_does_not_come_back() {
        for gone in ["data/ciris_engine.db", "data/ciris_engine.db.ceg"] {
            let h = home("stop-moved");
            fill(&h);
            std::fs::create_dir_all(h.join("data/ciris_engine.db.ceg/log")).expect("dir");
            for f in ["ciris_engine.db-wal", "ciris_engine.db.ceg/lock", "ciris_engine.db.ceg/log/0"] {
                std::fs::write(h.join("data").join(f), b"marker-word").expect("file");
            }
            committed(&h, "reset", Item::RESET);
            let gone = h.join(gone);
            if gone.is_dir() { std::fs::remove_dir_all(&gone) } else { std::fs::remove_file(&gone) }.expect("the cut-off deletion");
            #[cfg(unix)]
            if !is_root() {
                hold(&h.join("data"), true);
                let refused = finish_pending_within(&cfg_at(&h), Start::BeforeAnythingOpens, 2, std::time::Duration::from_millis(1));
                hold(&h.join("data"), false);
                assert!(refused.is_err() && h.join(PENDING).exists(), "it started on what was to be deleted");
            }
            assert!(finish_pending(&cfg_at(&h), Start::BeforeAnythingOpens).expect("finish"));
            assert!(!h.join("data").exists() && !h.join(PENDING).exists(), "something of the store is left");
            let _ = std::fs::remove_dir_all(&h);
        }
    }

    /// CIRISServer#1189: everything went, and the store, open until the process ends,
    /// made its folder again for one more file. The next start clears that, leaves what
    /// was put into the home for it, and the start after that clears nothing.
    #[test]
    fn what_the_open_store_wrote_after_it_was_erased_goes_at_the_next_start() {
        let h = home("stop-late");
        fill(&h);
        assert!(clear_now(&cfg_at(&h), "reset", Item::RESET).not_removed.is_empty());
        the_store_once_more(&h, "reset");
        let late = h.join("data/ciris_engine.db.ceg/log");
        std::fs::create_dir_all(&late).expect("the folder, made again");
        std::fs::write(late.join("7"), b"marker-word").expect("one more file");
        std::fs::write(h.join(".env"), b"new").expect("the next start's own");
        assert!(finish_pending(&cfg_at(&h), Start::BeforeAnythingOpens).expect("finish"));
        assert!(!h.join("data").exists(), "the next start would have opened it");
        assert!(h.join(".env").exists() && h.join("identity/ed25519.sealed").exists());
        fill(&h);
        assert!(!finish_pending(&cfg_at(&h), Start::NodeStart).expect("finish"));
        assert!(h.join("data/ciris_engine.db").exists(), "the new node's data went at the start after");
        let _ = std::fs::remove_dir_all(&h);
    }

    /// The same for Erase everything: the key goes, the ends stay.
    #[test]
    fn a_stop_after_the_commit_of_erase_everything_keeps_the_ends_and_takes_the_key() {
        let h = home("stop-wipe");
        fill(&h);
        committed(&h, "wipe", Item::WIPE);
        assert!(finish_pending(&cfg_at(&h), Start::NodeStart).expect("finish"));
        assert!(!h.join("identity").exists(), "Erase everything kept the key");
        assert_eq!(crate::owner_binding_ends::load(&h).expect("ends"), vec![sample_ends()]);
        let _ = std::fs::remove_dir_all(&h);
    }

    /// A record rewritten by a clear that leaves something in use keeps the
    /// ends it carries (they leave only through the start that finishes it).
    #[test]
    fn a_record_rewritten_by_the_clear_keeps_its_ends() {
        let h = home("keep-ends");
        fill(&h);
        committed(&h, "reset", Item::RESET);
        let _ = clear_now(&cfg_at(&h), "reset", Item::RESET);
        let (record, parsed) = read_pending(&h).expect("read").expect("the record is kept: it was there before");
        assert!(parsed);
        assert_eq!(record.ends, vec![sample_ends()]);
        let _ = std::fs::remove_dir_all(&h);
    }

    /// CIRISServer#1092: Erase everything names, by id, only what is really
    /// left on this device, and a secret by its own id.
    #[test]
    fn the_places_left_are_listed_by_id_and_only_when_there() {
        let base = home("places");
        let h = base.join("node-home");
        let user = base.join("user");
        let cwd = base.join("cwd");
        for d in [&h, &user, &cwd] {
            std::fs::create_dir_all(d).expect("dir");
        }
        assert!(places_left(&h, Some(&user), Some(&cwd)).is_empty(), "nothing there, nothing listed");
        for (dir, file) in [
            ("ciris/adapters/weather", "manifest.json"),
            (".ciris/skill_drafts", "draft.json"),
            ("ciris/secrets", "gateway.secret.enc"),
        ] {
            std::fs::create_dir_all(user.join(dir)).expect("dir");
            std::fs::write(user.join(dir).join(file), b"x").expect("file");
        }
        std::fs::write(user.join(".ciris/llm_capture.jsonl"), b"{}").expect("capture");
        std::fs::create_dir_all(cwd.join(".ciris_keys")).expect("dir");
        std::fs::write(cwd.join(".ciris_keys/secrets_master.key"), b"k").expect("key");
        assert_eq!(
            places_left(&h, Some(&user), Some(&cwd)),
            vec!["imported_skills", "skill_drafts", "assistant_debug_recording", "assistant_signing_secret", "assistant_keys"]
        );
        // Inside the home, Erase everything removes the secrets and the keys
        // itself: they are not listed as left.
        assert_eq!(places_left(&user.join("ciris"), Some(&user), Some(&user.join("ciris"))), vec!["imported_skills", "skill_drafts", "assistant_debug_recording"]);
        let _ = std::fs::remove_dir_all(&base);
    }

    /// CIRISServer#1092: `node:reset-ends-ownership` is named only with the
    /// whole of it wired: both acts go through `end_ownership_then_clear`
    /// before anything is removed, the start puts the kept ends, the owner
    /// reading leaves the ended bindings out, and conformance names the word.
    #[test]
    fn the_ownership_feature_is_named_only_with_the_ending_wired() {
        let here = include_str!("system_data.rs");
        let code = here.split("#[cfg(test)]").next().expect("the code before the tests");
        for handler in ["async fn reset_account(", "async fn wipe_signing_key("] {
            let body = code.split(handler).nth(1).expect("the handler").split("\nasync fn ").next().unwrap_or_default();
            let end = body.find("end_ownership_then_clear(").expect("the handler ends the ownership");
            let clear = body.find("clear_now(").unwrap_or(usize::MAX);
            assert!(end < clear, "{handler} removes something before it ends the ownership");
        }
        assert!(include_str!("compose.rs").contains("owner_binding_ends::apply_at_start(&engine"), "the start puts no kept ends");
        assert!(include_str!("auth/ownership.rs").contains("owner_binding_ends::is_ended(&id)"), "the owner reading reads ended bindings");
        assert!(include_str!("conformance.rs").contains("FEATURE_RESET_ENDS_OWNERSHIP"), "the word is not named");
        assert_eq!(FEATURE_RESET_ENDS_OWNERSHIP, "node:reset-ends-ownership");
    }

    /// CIRISServer#1092: what the reset answers when the owner's key does not
    /// open here, by its own id.
    #[test]
    fn a_reset_that_could_not_end_the_ownership_says_so_by_its_own_id() {
        let o = ResetOwnership::KeyNotHere("the owner's key: not here".to_owned());
        assert_eq!(o.word(), "not_ended");
        assert_eq!(o.count(), 0);
        let v = o.not_ended();
        assert_eq!(v["reason_id"], "system_data.ownership_not_ended");
        for said in [v["error"].as_str().unwrap_or_default(), "x"] {
            let low = said.to_lowercase();
            assert!(!low.contains("reset") && !low.contains("wipe"), "a person reads the owner's names only: {said}");
        }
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
        write_pending(&h, &Pending { kind: "reset".into(), at, items: vec!["logs".into()], could_not_clear: vec![], ends: Vec::new() })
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
            &Pending { kind: "wipe".into(), at: chrono::Utc::now().timestamp(), items: vec!["data".into(), "identity".into()], could_not_clear: vec![], ends: Vec::new() },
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
            &Pending { kind: "reset".into(), at: chrono::Utc::now().timestamp(), items: vec!["data".into()], could_not_clear: vec![], ends: Vec::new() },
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
        write_pending(&h, &Pending { kind: "reset".into(), at, items: vec!["logs".into()], could_not_clear: vec![], ends: Vec::new() })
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
