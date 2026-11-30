//! **A pair room the person asked for — kept on disk** (0.5.218, edge v38 /
//! persist v52, CIRISPersist#955).
//!
//! Since edge v38 a pair room joins in two steps: the CREATOR (the smaller
//! fed-ID, `chat::PairRole`) founds it alone and proposes the other person;
//! the JOINER accepts. When the joiner's person calls `POST /v1/chat` for a
//! contact before the creator's invitation has reached their node, there is
//! nothing to accept yet — so the request is recorded here, and the
//! invitation is accepted when it lands (on the next read of the room, or the
//! compose loop's membership sweep).
//!
//! # Why this is consent, and the only thing it is consent to
//!
//! The maintainer's ruling (2026-09-30, CIRISConstitution#133): nobody joins a
//! family or community without their OWN consent, and a contact grant is not
//! it. Ruled on this path the same day: *the person's own `POST /v1/chat` for
//! that contact IS their act of consent to that pair room.* So an intent
//! records exactly that act — `{pair_id, contact_person, asked_at}` — and
//! [`advance`] accepts an invitation ONLY when it matches a recorded intent on
//! all three counts: the invitation is into that `pair_id`, it invites THIS
//! node's person, and its proposer resolves (`admission_identity_for_writer`)
//! to that `contact_person`. **Nothing else is ever auto-accepted** — not an
//! invitation into another room, not one from another person into the same
//! derived id, not a family or community invitation. Those wait in
//! `GET /v1/self/invites` for the person.
//!
//! # Why on disk, and the lifecycle
//!
//! Process memory forgot the request on a restart, and the person's act would
//! silently have to be repeated. The file mirrors `mls-claims.json`
//! (`mls_state`): one small JSON file in the node's user-seed directory,
//! written (temp + rename) BEFORE anything depends on it — `POST /v1/chat`
//! refuses rather than answer `awaiting_invitation` over an intent it could
//! not keep — and fallible by name. An intent is REMOVED once the room seats
//! this person, once the matching invitation is declined, expired or
//! withdrawn, or after [`MAX_AGE_DAYS`] (persist's longest proposal life) with
//! no invitation at all. It is not secret: it names two public fed-IDs.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::gone::edge::membership::{self as em, GroupScope};
use crate::gone::persist::federation::FederationDirectory;

/// The sidecar's file name, in the node's user-seed directory.
pub const PAIR_INTENTS_FILE: &str = "pair-intents.json";

/// An intent no invitation answered in this long is dropped: persist bounds a
/// proposal's life at 30 days, so nothing older can still be answered.
pub const MAX_AGE_DAYS: i64 = 30;

/// One request: this node's person asked to open `pair_id` with
/// `contact_person`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairIntent {
    pub pair_id: String,
    pub contact_person: String,
    pub asked_at: chrono::DateTime<chrono::Utc>,
}

fn path_in(seed_dir: &Path) -> PathBuf {
    seed_dir.join(PAIR_INTENTS_FILE)
}

/// Every recorded intent. An unreadable file is logged and read as none —
/// nothing is auto-accepted on a guess.
pub fn read(seed_dir: &Path) -> Vec<PairIntent> {
    let path = path_in(seed_dir);
    match std::fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_else(|e| {
            tracing::warn!(path = %path.display(), error = %e, "pair intents unreadable — nothing is auto-accepted until the person asks again");
            Vec::new()
        }),
        Err(_) => Vec::new(),
    }
}

/// Serializes every read-modify-write of the intents file in this process: two
/// concurrent `POST /v1/chat` calls each read the file, add their intent and
/// write it back, and without this one of the two intents is lost.
static WRITE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn write(seed_dir: &Path, intents: &[PairIntent]) -> Result<(), String> {
    let path = path_in(seed_dir);
    if intents.is_empty() {
        return match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("remove pair intents at {}: {e}", path.display())),
        };
    }
    let bytes = serde_json::to_vec(intents).map_err(|e| format!("encode pair intents: {e}"))?;
    // A temp name per WRITE, not per file: two writers sharing one temp path
    // race — the first rename moves it away and the second fails "cannot find
    // the file" (seen on Windows CI, `concurrent_chat_creation_is_an_idempotent_success`).
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let tmp = path.with_extension(format!(
        "json.{}.{}.tmp",
        std::process::id(),
        SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::write(&tmp, bytes)
        .and_then(|()| std::fs::rename(&tmp, &path))
        .map_err(|e| format!("write pair intents at {}: {e}", path.display()))
}

/// Record that this node's person asked to open `pair_id` with
/// `contact_person`. Idempotent (the FIRST `asked_at` is kept). An `Err`
/// means the intent is not durable and the caller must not promise it.
pub fn record(seed_dir: &Path, pair_id: &str, contact_person: &str) -> Result<(), String> {
    let _guard = WRITE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut intents = read(seed_dir);
    if intents
        .iter()
        .any(|i| i.pair_id == pair_id && i.contact_person == contact_person)
    {
        return Ok(());
    }
    intents.push(PairIntent {
        pair_id: pair_id.to_owned(),
        contact_person: contact_person.to_owned(),
        asked_at: chrono::Utc::now(),
    });
    write(seed_dir, &intents)
}

/// Drop every intent for `pair_id`.
pub fn forget(seed_dir: &Path, pair_id: &str) -> Result<(), String> {
    let _guard = WRITE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut intents = read(seed_dir);
    let before = intents.len();
    intents.retain(|i| i.pair_id != pair_id);
    if intents.len() == before {
        return Ok(());
    }
    write(seed_dir, &intents)
}

fn drop_intent(seed_dir: &Path, pair_id: &str, why: &str) {
    match forget(seed_dir, pair_id) {
        Ok(()) => tracing::info!(pair_id, why, "pair intent removed"),
        Err(e) => tracing::warn!(pair_id, why, error = %e, "pair intent could not be removed"),
    }
}

/// **Act on every recorded intent** for `me` (this node's person): accept a
/// MATCHING invitation (see the module docs — into that pair, for `me`, from
/// that contact's person), signed by `signer` (`me`'s person or a device
/// acting for them, which persist admits for a reply); remove the intent once
/// `me` is seated, once the matching invitation is declined / expired /
/// withdrawn, or once it is older than [`MAX_AGE_DAYS`]. Returns the rooms
/// whose invitation it accepted.
pub async fn advance(
    dir: &dyn FederationDirectory,
    seed_dir: &Path,
    me: &str,
    signer: &crate::gone::edge::identity::LocalSigner,
) -> Vec<String> {
    todo!("0.6 rev1: advance used a substrate API that is gone ([E0061] this function takes 0 arguments but 2 arguments were supplied)")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_intent_survives_a_reread_and_is_removed_by_name() {
        let dir = std::env::temp_dir().join(format!(
            "pair-intents-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        record(&dir, "chat:pair:v1:x", "bob").expect("record");
        record(&dir, "chat:pair:v1:x", "bob").expect("idempotent");
        record(&dir, "chat:pair:v1:y", "carol").expect("second");
        let got = read(&dir);
        assert_eq!(got.len(), 2, "{got:?}");
        assert!(dir.join(PAIR_INTENTS_FILE).exists(), "durable on disk");
        forget(&dir, "chat:pair:v1:x").expect("forget");
        assert_eq!(read(&dir).len(), 1);
        forget(&dir, "chat:pair:v1:y").expect("forget the last");
        assert!(
            !dir.join(PAIR_INTENTS_FILE).exists(),
            "no file once none remain"
        );
    }
}

#[cfg(test)]
mod concurrency_tests {
    use super::*;

    /// Many concurrent records into ONE file: every write lands (no shared
    /// temp path to lose a rename) and no intent is dropped (the read-modify-
    /// write is serialized).
    #[test]
    fn concurrent_records_neither_fail_nor_lose_an_intent() {
        let dir = std::env::temp_dir().join(format!(
            "ciris-pair-intents-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        const THREADS: usize = 32;
        const EACH: usize = 25;
        let threads: Vec<_> = (0..THREADS)
            .map(|i| {
                let d = dir.clone();
                std::thread::spawn(move || {
                    for j in 0..EACH {
                        record(&d, &format!("pair-{i}-{j}"), &format!("person-{i}"))?;
                    }
                    Ok::<(), String>(())
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap().expect("every concurrent record lands");
        }
        assert_eq!(
            read(&dir).len(),
            THREADS * EACH,
            "no intent lost to a concurrent write"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
