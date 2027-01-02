//! **What is wrong with the store**, in the warnings of the node's health, which the app
//! shows already (CIRISServer#1180). Persist's own store goes on after a disk error and
//! says what it lost ([`News`]); nobody but the log heard of it otherwise.
//!
//! Read at the start, at each of the store's signals, and now and then: what ends without
//! a signal (there is room again) is taken back by the next look.

use std::sync::Arc;
use std::time::Duration;

use ciris_persist::store::ceg::News;
use tokio::sync::watch;

use crate::degradation::{clear, raise, Warning};
use crate::gone::persist::prelude::Engine;

const EVERY: Duration = Duration::from_secs(300);

const STOPPED: &str = "store.no_changes_until_restart";
const NO_ROOM: &str = "store.needs_room";
const INDEX: &str = "store.index_broken";
const KEYS: &str = "store.own_keys_missing";
const LOST: &str = "store.something_lost";
const ROOT: &str = "store.no_trust_root";
const HALT: &str = "store.halt_record_damaged";
const LEFT: &str = "store.left_out_at_the_move";
const ALL: [&str; 8] = [STOPPED, NO_ROOM, INDEX, KEYS, LOST, ROOT, HALT, LEFT];

/// What of the news a person or whoever runs the node can do something about.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Told {
    stopped: bool,
    /// So many bytes should be free, at least; 0: nobody can say how many.
    needs_room: Option<u64>,
    index: bool,
    keys: bool,
    lost: bool,
    no_root: bool,
    halt: bool,
    left: usize,
}

impl Told {
    fn of(n: &News) -> Self {
        let t = &n.trouble;
        let for_room = t.reserve_missing.max(t.room_at_least);
        Self {
            stopped: n.stopped_for_writes.is_some(),
            needs_room: (for_room > 0).then_some(for_room),
            index: n.index_broken_since.is_some() && t.room_at_least == 0,
            keys: !n.keys_missing.is_empty(),
            lost: n.records_lost || n.statements_lost || n.facts_named > 0 || !n.logs_lost.is_empty() || !n.damaged.is_empty(),
            no_root: n.opened_without_root.is_some(),
            halt: !n.halt_records_damaged.is_empty() || !n.halt_records_not_read.is_empty(),
            left: n.left_at_move.len(),
        }
    }

    fn warnings(&self) -> Vec<Warning> {
        let mut out = Vec::new();
        if self.stopped {
            out.push(Warning::critical(STOPPED, "This device can't save anything new since an error of its disk. Close CIRIS and open it again."));
        }
        if let Some(bytes) = self.needs_room {
            // Whole megabytes, and never "0 MB".
            let mb = bytes.div_ceil(1_000_000).max(1);
            out.push(Warning::critical(
                NO_ROOM,
                format!("This device has too little storage space to save anything new. Free up at least {mb} MB. Deleting still works."),
            ));
        }
        if self.index {
            out.push(Warning::error(INDEX, "Part of what this device keeps can't be found right now. It is being repaired."));
        }
        if self.keys {
            out.push(Warning::critical(
                KEYS,
                "This device can't open the keys it keeps for its rooms and files. Nothing was deleted, and your other devices are not affected.",
            ));
        }
        if self.lost {
            out.push(Warning::error(LOST, "Something this device had saved was damaged or lost. What your other devices or the people in your rooms still have is fetched again."));
        }
        if self.no_root {
            out.push(Warning::error(ROOT, "This device lost the record of whom its network trusts, and trusts nobody by it until it has the record again."));
        }
        if self.halt {
            out.push(Warning::error(HALT, "This device can't read its record of an emergency stop, so it keeps to the stop until somebody has looked."));
        }
        if self.left > 0 {
            out.push(Warning::advisory(LEFT, format!("{} damaged records were left out when this device's store was updated.", self.left)));
        }
        out
    }
}

/// What is wrong with this store now, as the node's health says it: empty where all is
/// well, `None` where the store is none of Persist's own.
#[must_use]
pub fn now(engine: &Engine) -> Option<Vec<Warning>> {
    engine.store_news().map(|n| Told::of(&n).warnings())
}

/// Raise what is so, and take back what is so no longer.
fn say(told: &Told, was: &Told) {
    let now = told.warnings();
    for code in ALL {
        if !now.iter().any(|w| w.code == code) {
            clear(code);
        }
    }
    if told != was {
        // Counts and yes or no: nothing of what is kept is in it.
        if *told == Told::default() {
            tracing::info!("the store: all is well again");
        } else {
            tracing::error!(?told, "the store: something is wrong with it");
        }
    }
    now.into_iter().for_each(raise);
}

/// Look until `stop` turns true (or its sender drops). Nothing where the store is none of
/// Persist's own.
pub fn spawn(engine: Arc<Engine>, mut stop: watch::Receiver<bool>) {
    let Some(mut signals) = engine.store_signals() else { return };
    crate::workload::spawn_loop("store_state", async move {
        let mut was = Told::default();
        loop {
            // Many at once are one look.
            while signals.try_recv().is_ok() {}
            if let Some(news) = engine.store_news() {
                let told = Told::of(&news);
                say(&told, &was);
                was = told;
            }
            tokio::select! {
                s = signals.recv() => if s.is_none() { break },
                () = tokio::time::sleep(EVERY) => {}
                s = stop.changed() => if s.is_err() || *stop.borrow() { break },
            }
        }
        ALL.iter().for_each(|code| {
            clear(code);
        });
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_store_that_is_well_warns_of_nothing_and_each_trouble_has_its_own_code() {
        assert!(Told::default().warnings().is_empty());
        let all = Told { stopped: true, needs_room: Some(1), index: true, keys: true, lost: true, no_root: true, halt: true, left: 2 };
        let codes: Vec<String> = all.warnings().into_iter().map(|w| w.code).collect();
        assert_eq!(codes, ALL);
    }

    #[test]
    fn the_room_it_needs_is_said_in_whole_megabytes() {
        let said = |bytes| Told { needs_room: Some(bytes), ..Told::default() }.warnings()[0].message.clone();
        assert!(said(1).contains("at least 1 MB"));
        assert!(said(64_000_001).contains("at least 65 MB"));
    }
}
