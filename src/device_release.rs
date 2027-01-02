//! **The wipe of a released node at its start.**
//!
//! When [`MARKER`] is in the home, [`wipe_if_released`] deletes the data and
//! identity directories (the node key, the transport identity, the keyring,
//! every user seed), the claim PIN and the device-auth session before any key is
//! opened, and the node that starts after it is a new one that anyone can claim.
//!
//! **Nothing in this release writes the marker.** Until 0.5 a node asked by
//! itself whether its owner's devices had taken it off, and marked its home. What
//! it asked reads rows that are no longer written, so the question is gone. What a
//! device does that was taken off its person's list is `crate::device_removal`'s.

use std::path::Path;

use crate::config::ServerConfig;

/// In the node's home: it was released. Read and acted on at the next boot.
pub const MARKER: &str = "released.json";

/// Left in the home by a wipe: when it happened, and nothing about who owned
/// the device. `GET /v1/setup/status` reports it while the node is unclaimed,
/// so the first-run screen can say "this device was released and erased"
/// rather than show a node that simply went away.
pub const WIPED: &str = "wiped.json";

/// When this home was wiped after a release, if it was.
#[must_use]
pub fn wiped_at(home: &Path) -> Option<String> {
    let body = std::fs::read_to_string(home.join(WIPED)).ok()?;
    serde_json::from_str::<serde_json::Value>(&body)
        .ok()?
        .get("wiped_at")?
        .as_str()
        .map(str::to_owned)
}

/// The device-auth session file the setup routes keep in the home.
const DEVICE_AUTH_SESSION: &str = ".device_auth_session.json";

/// **Wipe a released node at boot.** When [`MARKER`] is in the home, delete
/// the data and identity directories, the claim PIN and the device-auth
/// session, then the marker itself. Returns whether it wiped. Runs before any
/// key is opened, so the node that boots after it is a new node.
///
/// # Errors
/// A path that exists could not be removed; the marker stays, so the next boot
/// tries again rather than booting on half a node.
pub fn wipe_if_released(cfg: &ServerConfig) -> anyhow::Result<bool> {
    let marker = cfg.home.join(MARKER);
    if !marker.exists() {
        return Ok(false);
    }
    let why = std::fs::read_to_string(&marker).unwrap_or_default();
    tracing::warn!(
        home = %cfg.home.display(),
        marker = %why.trim(),
        "RELEASED BY ITS OWNER'S ROSTER — wiping this node: its data, its keys and its identity \
         are deleted and it boots as a new, unclaimed node. The owner's data belongs to their \
         roster, never to this device."
    );
    for dir in [&cfg.data_dir, &cfg.identity_dir] {
        if dir.exists() {
            std::fs::remove_dir_all(dir)
                .map_err(|e| anyhow::anyhow!("wipe {}: {e}", dir.display()))?;
        }
    }
    for file in [cfg.claim_pin_file(), cfg.home.join(DEVICE_AUTH_SESSION)] {
        if file.exists() {
            std::fs::remove_file(&file)
                .map_err(|e| anyhow::anyhow!("wipe {}: {e}", file.display()))?;
        }
    }
    // What the first-run screen reads: when, never whose.
    let _ = std::fs::write(
        cfg.home.join(WIPED),
        serde_json::json!({ "wiped_at": chrono::Utc::now().to_rfc3339() }).to_string(),
    );
    std::fs::remove_file(&marker)
        .map_err(|e| anyhow::anyhow!("remove {}: {e}", marker.display()))?;
    tracing::warn!(
        home = %cfg.home.display(),
        "wipe complete — booting as a new node; claim it with the PIN printed below"
    );
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg_in(home: &Path) -> ServerConfig {
        ServerConfig::from_home(home.to_path_buf(), "ciris-test".into()).expect("config")
    }

    #[test]
    fn a_marked_home_is_wiped_and_an_unmarked_one_is_not() {
        let home = std::env::temp_dir().join(format!(
            "ciris-release-wipe-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        std::fs::create_dir_all(&home).unwrap();
        let cfg = cfg_in(&home);
        cfg.ensure_dirs().unwrap();
        std::fs::write(cfg.data_dir.join("engine.db"), b"rows").unwrap();
        std::fs::write(cfg.identity_dir.join("node.seed"), b"key").unwrap();
        std::fs::write(cfg.claim_pin_file(), b"1234-5678").unwrap();
        std::fs::write(home.join("operator.toml"), b"kept").unwrap();

        assert!(!wipe_if_released(&cfg).unwrap(), "no marker, nothing wiped");
        assert!(cfg.data_dir.join("engine.db").exists());

        std::fs::write(home.join(MARKER), br#"{"owner_key_id":"owner-x"}"#).unwrap();
        assert!(wipe_if_released(&cfg).unwrap());
        assert!(!cfg.data_dir.exists() && !cfg.identity_dir.exists());
        assert!(!cfg.claim_pin_file().exists());
        assert!(!home.join(MARKER).exists(), "the marker goes last");
        assert!(
            wiped_at(&home).is_some(),
            "the wipe is reported, when and not whose"
        );
        assert!(
            !std::fs::read_to_string(home.join(WIPED))
                .unwrap()
                .contains("owner-x"),
            "nothing of the former owner survives the wipe"
        );
        assert!(
            home.join("operator.toml").exists(),
            "what the operator put in the home is theirs, not the owner's"
        );
        let _ = std::fs::remove_dir_all(&home);
    }
}
