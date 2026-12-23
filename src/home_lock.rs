//! One `ciris-server` serves a home at a time (0.7.7, CIRISClient#651).
//!
//! An app started two nodes on one home in the same second. Each opened the
//! store; the one that lost the mesh port went on serving without a mesh, and
//! nothing told the person. The program takes a lock on its home first. A
//! second one waits a little, since a node that was just stopped may still be
//! closing, and then ends with an exit code of its own, having touched no port
//! and no store.
//!
//! Only the program `ciris-server` does this. A node inside an agent or an app
//! may be started again in one process while the old one is still closing.
//! The system drops the lock with the process, however that ends: a lock file
//! left behind locks nobody out.

use std::fs::{File, OpenOptions, TryLockError};
use std::path::Path;
use std::time::{Duration, Instant};

/// The exit code of a start on a home that is in use (`EX_TEMPFAIL`).
pub const EXIT_HOME_IN_USE: i32 = 75;
/// How long a start waits for a node that is still closing.
pub const WAIT: Duration = Duration::from_secs(10);
/// The file the lock is on, in the home.
const FILE: &str = "serving.lock";

/// What came of asking for a home.
#[derive(Debug)]
pub enum Home {
    /// This process serves it for as long as the file is kept.
    Ours(File),
    /// Another process serves it.
    InUse,
    /// This file system knows no locks, or the file could not be made: the
    /// start goes on as it did before there was a lock.
    NoLock(std::io::Error),
}

/// Take `home`, waiting up to `wait` for whoever holds it.
#[must_use]
pub fn take(home: &Path, wait: Duration) -> Home {
    let open = || -> std::io::Result<File> {
        std::fs::create_dir_all(home)?;
        OpenOptions::new().create(true).truncate(false).write(true).open(home.join(FILE))
    };
    let file = match open() {
        Ok(f) => f,
        Err(e) => return Home::NoLock(e),
    };
    let began = Instant::now();
    loop {
        match file.try_lock() {
            Ok(()) => return Home::Ours(file),
            Err(TryLockError::WouldBlock) if began.elapsed() < wait => std::thread::sleep(Duration::from_millis(100)),
            Err(TryLockError::WouldBlock) => return Home::InUse,
            Err(TryLockError::Error(e)) => return Home::NoLock(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_at_a_time_and_free_again_when_the_first_is_gone() {
        let home = std::env::temp_dir().join(format!("ciris-home-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        let Home::Ours(first) = take(&home, Duration::ZERO) else { panic!("a home nobody serves") };
        assert!(matches!(take(&home, Duration::from_millis(150)), Home::InUse), "it is served already");
        let closing = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            drop(first);
        });
        assert!(matches!(take(&home, Duration::from_secs(5)), Home::Ours(_)), "the first was only still closing");
        closing.join().unwrap();
        assert!(home.join(FILE).exists());
        assert!(matches!(take(&home, Duration::ZERO), Home::Ours(_)), "a file left behind locks nobody out");
        let _ = std::fs::remove_dir_all(&home);
    }
}
