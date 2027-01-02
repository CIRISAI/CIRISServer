//! **How far this start is, for whoever started the node** (CIRISServer#1180).
//!
//! The move into Persist's own store runs inside the first open, and nothing is served
//! until it is over: a hundred seconds and more with a big store. Whoever holds the
//! process (the desktop start, the app) waits for an answer on the port and would take
//! such a start for one that failed. `compose_status` is read inside the process alone;
//! so the same two words stand in a small file beside the store:
//!
//! `<home>/data/start-status.json`
//! `{"pid": 4711, "at_ms": 1767300000000, "store_move": {…}|null, "store_refused": {…}|null}`
//!
//! It is there while a move runs, made anew each second, and after a start that ended
//! because the store was not moved. In any other case there is none. A reader asks
//! whether `pid` is the node it started; a `store_move` older than a few seconds is one
//! of a node that is gone. It holds numbers and a `reason_id`, nothing of anybody's.

use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, RecvTimeoutError, Sender};
use std::time::Duration;

use serde_json::{json, Value};

/// The file, in the folder of the store.
pub const NAME: &str = "start-status.json";

const EVERY: Duration = Duration::from_secs(1);

/// The file follows the move for as long as this lives.
pub(crate) struct Told {
    file: PathBuf,
    over: Option<Sender<()>>,
    writer: Option<std::thread::JoinHandle<()>>,
    refused: bool,
}

impl Told {
    /// From here on; what an earlier start left is taken away. `at`: where the move is,
    /// `None` while none runs.
    pub(crate) fn begin(data_dir: &Path, at: impl Fn() -> Option<Value> + Send + 'static) -> Self {
        let file = data_dir.join(NAME);
        let _ = std::fs::remove_file(&file);
        let (over, ended) = channel();
        let to = file.clone();
        let writer = std::thread::Builder::new()
            .name("start-told".into())
            .spawn(move || {
                let mut there = false;
                loop {
                    match at() {
                        Some(at) => there |= write(&to, &at, &Value::Null),
                        None if there => {
                            let _ = std::fs::remove_file(&to);
                            there = false;
                        }
                        None => {}
                    }
                    if !matches!(ended.recv_timeout(EVERY), Err(RecvTimeoutError::Timeout)) {
                        return;
                    }
                }
            })
            .ok();
        Self { file, over: Some(over), writer, refused: false }
    }

    /// This start ends, and why: the file stays for whoever started it.
    pub(crate) fn refused(&mut self, why: &Value) {
        self.stop();
        self.refused = write(&self.file, &Value::Null, why);
    }

    fn stop(&mut self) {
        drop(self.over.take());
        if let Some(w) = self.writer.take() {
            let _ = w.join();
        }
    }
}

impl Drop for Told {
    fn drop(&mut self) {
        self.stop();
        if !self.refused {
            let _ = std::fs::remove_file(&self.file);
        }
    }
}

/// Whole or not at all. Where it can't be written the start goes on without it.
fn write(file: &Path, moving: &Value, refused: &Value) -> bool {
    let said = json!({
        "pid": std::process::id(),
        "at_ms": chrono::Utc::now().timestamp_millis(),
        "store_move": moving,
        "store_refused": refused,
    });
    let new = file.with_extension("json.new");
    std::fs::write(&new, said.to_string()).and_then(|()| std::fs::rename(&new, file)).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    fn read(dir: &Path) -> Option<Value> {
        serde_json::from_slice(&std::fs::read(dir.join(NAME)).ok()?).ok()
    }

    fn until(what: &str, is: impl Fn() -> bool) {
        for _ in 0..100 {
            if is() {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("{what}: not within ten seconds");
    }

    #[test]
    fn the_file_follows_a_move_and_goes_with_it() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(NAME), "of an earlier start").unwrap();
        let at = Arc::new(Mutex::new(None));
        let told = Told::begin(dir.path(), {
            let at = Arc::clone(&at);
            move || at.lock().unwrap().clone()
        });
        assert!(!dir.path().join(NAME).exists(), "what an earlier start left is gone, and nothing is said where nothing moves");
        *at.lock().unwrap() = Some(json!({ "step": "copying", "done": 1, "of": 2 }));
        until("the move is told", || read(dir.path()).is_some_and(|v| v["store_move"]["done"] == 1));
        let said = read(dir.path()).unwrap();
        assert_eq!((&said["pid"], &said["store_refused"]), (&json!(std::process::id()), &Value::Null));
        *at.lock().unwrap() = None;
        until("it goes when the move is over", || !dir.path().join(NAME).exists());
        drop(told);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0, "nothing is left beside the store");
    }

    #[test]
    fn a_refusal_stays_for_whoever_started_the_node() {
        let dir = tempfile::tempdir().unwrap();
        let mut told = Told::begin(dir.path(), || Some(json!({ "step": "preparing" })));
        told.refused(&json!({ "reason_id": "store_move.no_room", "need_bytes": 9, "free_bytes": 1 }));
        drop(told);
        let said = read(dir.path()).expect("it outlives the start");
        assert_eq!((&said["store_move"], &said["store_refused"]["reason_id"]), (&Value::Null, &json!("store_move.no_room")));
        // The next start takes it away.
        drop(Told::begin(dir.path(), || None));
        assert!(read(dir.path()).is_none());
    }
}
