//! **This build's own manifest, handed to Verify** (CIRISServer#1181).
//!
//! Verify runs inside this library. Its Level 1 compares the library's file and its
//! code in memory with a build manifest the host gives it, and it does not read
//! whether that manifest's row stands: the host's store does. So this node reads the
//! row of its own build, asks a seat for it where it holds none, and hands both over,
//! again whenever the standing changes. That is all: it decides nothing.
//!
//! On every platform, phones included: an app carries the library of the wheel
//! unchanged. Only a wheel's library is registered, so another build hands nothing
//! over, and Verify says that there is no manifest.

use std::sync::Arc;
use std::time::Duration;

use ciris_persist::Engine;
use ciris_verify_core::edition2::build_manifest;
use ciris_verify_core::running_build::{host_build, set_host_build, HostBuild};
use sha2::{Digest, Sha256};

use crate::registry_builds::{SeatsUpstream, Upstream};
use crate::self_manifest::{hints_for, pull_tree_blob, target, LANDING, PROJECT, VERSION};

/// How often the held row is read again: a withdrawal arrives by itself.
const AGAIN: Duration = Duration::from_secs(600);
/// How long after the start a seat is asked, which the start never waits for. What is
/// held already is read at once.
const FIRST_ASK: Duration = Duration::from_secs(20);
/// While the row does not stand, a seat that could be asked is asked again after this.
const ASK_EVERY: Duration = Duration::from_secs(3_600);
/// And while none could be (a phone that started offline), after this.
const ASK_SOON: Duration = Duration::from_secs(60);

/// The target the build manifest of `target`'s library names, in Verify's words
/// (`registry::current_target`): the triple, and on Android the name of the ABI.
/// `None`: this is no wheel's library.
#[must_use]
pub fn build_target(target: &str) -> Option<&str> {
    Some(match target.strip_prefix("wheel-")? {
        "aarch64-linux-android" => "android-arm64-v8a",
        "armv7-linux-androideabi" => "android-armeabi-v7a",
        "x86_64-linux-android" => "android-x86_64",
        triple => triple,
    })
}

/// What is held of the build `project` `version` for the target `named`, as Verify takes it;
/// `None` where no row with its blob is held.
///
/// # Errors
/// The store could not be read, or still waits for a row.
pub async fn held(engine: &Engine, project: &str, version: &str, named: &str) -> Result<Option<HostBuild>, String> {
    let list = engine.builds_of(project, version, Some(named)).await.map_err(|e| e.to_string())?;
    let Some(e) = list.iter().find(|e| e.standing.stands).or_else(|| list.iter().find(|e| e.blob_held)).or_else(|| list.first()) else {
        return Ok(None);
    };
    if !e.blob_held {
        pull_tree_blob(&e.row).await;
        return Ok(None);
    }
    let (Some(m), Some(hash)) = (&e.standing.manifest, e.standing.manifest_hash) else { return Ok(None) };
    let blob = build_manifest::encode(m).map_err(|e| e.token().to_owned())?;
    // Verify gets the very bytes the row names, or nothing.
    if <[u8; 32]>::from(Sha256::digest(&blob)) != hash {
        return Err("the manifest held does not write back to the bytes its row names".to_owned());
    }
    Ok(Some(HostBuild { manifest: hex::encode(blob), stands: e.standing.stands, standing: Some(e.standing.token()), row_id: Some(e.row.hex()) }))
}

/// Hand `now` to Verify, where it is not what Verify has. Whether it was new.
fn hand_over(now: Option<HostBuild>) -> bool {
    if host_build() == now {
        return false;
    }
    match &now {
        Some(b) => tracing::info!(stands = b.stands, standing = b.standing.as_deref().unwrap_or("-"), row_id = b.row_id.as_deref().unwrap_or("-"), "own build: its manifest was handed to Verify"),
        None => tracing::info!("own build: no manifest of it is held any more"),
    }
    set_host_build(now);
    true
}

/// Take a reading. Whether the build stands. A store that could not be read changes
/// nothing: what was read before holds until it can be read again.
fn take(read: Result<Option<HostBuild>, String>) -> bool {
    match read {
        Ok(b) => {
            let stands = b.as_ref().is_some_and(|b| b.stands);
            hand_over(b);
            stands
        }
        Err(e) => {
            tracing::debug!(error = %e, "own build: its row could not be read");
            host_build().is_some_and(|b| b.stands)
        }
    }
}

/// Ask the seats for the rows of this build. Whether one could be asked.
async fn ask(upstream: &dyn Upstream) -> bool {
    let mut asked = false;
    for hint in hints_for(PROJECT) {
        match upstream.rows_about(hint).await {
            Ok(()) => asked = true,
            Err(e) => tracing::debug!(error = %e, "own build: no seat could be asked"),
        }
    }
    asked
}

/// Keep Verify told, until `shutdown`.
pub fn spawn(engine: Arc<Engine>, mut shutdown: tokio::sync::watch::Receiver<bool>) -> tokio::task::JoinHandle<()> {
    crate::workload::spawn_loop("own_build", async move {
        let Some(named) = build_target(target()) else { return };
        let upstream = SeatsUpstream::new(Arc::clone(&engine));
        let work = async {
            // At once, so that an attestation right after a start has it.
            let mut stands = take(held(&engine, PROJECT, VERSION, named).await);
            tokio::time::sleep(FIRST_ASK).await;
            let mut next_ask = tokio::time::Instant::now();
            loop {
                if !crate::node_lifecycle::in_background() {
                    if !stands && tokio::time::Instant::now() >= next_ask {
                        let asked = ask(&upstream).await;
                        next_ask = tokio::time::Instant::now() + if asked { ASK_EVERY } else { ASK_SOON };
                        if asked {
                            tokio::time::sleep(LANDING).await;
                            // The first reading after the row came starts the pull of its blob.
                            let _ = held(&engine, PROJECT, VERSION, named).await;
                        }
                    }
                    stands = take(held(&engine, PROJECT, VERSION, named).await);
                }
                let wait = if stands { AGAIN } else { AGAIN.min(next_ask.saturating_duration_since(tokio::time::Instant::now())) };
                tokio::time::sleep(wait.max(Duration::from_secs(1))).await;
            }
        };
        tokio::select! {
            () = work => {}
            _ = shutdown.wait_for(|stop| *stop) => {}
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_wheels_library_is_a_registered_build() {
        assert_eq!(build_target("wheel-aarch64-linux-android"), Some("android-arm64-v8a"));
        assert_eq!(build_target("wheel-aarch64-apple-darwin"), Some("aarch64-apple-darwin"));
        assert_eq!(build_target("binary-x86_64-unknown-linux-gnu"), None);
    }

    /// One test, since what Verify holds is one for the process.
    #[test]
    fn a_store_that_cannot_be_read_takes_nothing_back() {
        let b = HostBuild { manifest: "00".into(), stands: true, standing: Some("stands".into()), row_id: Some("r".into()) };
        assert!(take(Ok(Some(b.clone()))));
        assert!(take(Err("busy".into())), "it still stands as far as is known");
        assert_eq!(host_build(), Some(b.clone()), "Verify keeps it");
        // A withdrawal is a reading, and counts.
        assert!(!take(Ok(Some(HostBuild { stands: false, ..b }))));
        assert!(!host_build().unwrap().stands);
        assert!(!take(Ok(None)));
        assert_eq!(host_build(), None);
    }

    #[test]
    fn a_build_is_named_as_verify_names_the_one_it_runs_in() {
        let wheel = format!("wheel-{}", env!("CIRIS_BUILD_TARGET"));
        assert_eq!(build_target(&wheel), Some(ciris_verify_core::registry::current_target()));
    }
}
