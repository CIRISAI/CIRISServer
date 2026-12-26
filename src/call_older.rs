//! **Which devices in a call run a node from before 0.7.10** (CIRISServer#1136).
//!
//! In a call of three or more devices (two people can have three) such a device
//! lets others in without waiting for its turn, and when several come close
//! together the call's keys can split: then some hear nobody (CIRISEdge#1245).
//! Nobody can mend that from the outside, but the app can say who has to update.
//!
//! Every node from 0.7.10 on sends each other device in the call a word of its
//! own (`Wire::Shows`: what its app can show, or that the app hasn't said). An
//! older node doesn't know the word and sends none. So a device that is linked
//! for [`WAIT`] and has not said it is an older one. A word that comes later
//! takes that back. Where Edge says that everybody in the call takes large
//! frames, all of them are new, whatever has not arrived.
//!
//! The app is told for each such device, once: `{type: "member_older", member,
//! node, older: true, what: ["joins_out_of_turn"]}`, and `older: false` if it
//! turns out otherwise. `what` names what that device does differently; an app
//! goes by the words it knows. Between two devices none of this matters.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

/// How long a linked device may say nothing. The word is sent at once, and
/// again after 2, 6 and 14 seconds where it could not be.
pub(crate) const WAIT: Duration = Duration::from_secs(20);

/// What a node before 0.7.10 does differently.
pub(crate) const WHAT: [&str; 1] = ["joins_out_of_turn"];

#[derive(Debug, Default)]
pub(crate) struct Older {
    linked: BTreeMap<String, Instant>,
    spoke: BTreeSet<String>,
    told: BTreeSet<String>,
}

impl Older {
    pub(crate) fn leg_up(&mut self, node: &str, now: Instant) {
        self.linked.entry(node.to_owned()).or_insert(now);
    }
    pub(crate) fn leg_down(&mut self, node: &str) {
        self.linked.remove(node);
    }
    /// The word came: that node is a new one.
    pub(crate) fn spoke(&mut self, node: &str) {
        self.spoke.insert(node.to_owned());
    }

    /// What the app has not heard yet: each device and whether it is an older
    /// one. `others`: the other devices in the call; `all_new`: Edge says so.
    pub(crate) fn news(&mut self, others: &BTreeSet<String>, all_new: bool, now: Instant) -> Vec<(String, bool)> {
        self.told.retain(|n| others.contains(n));
        let mut out = Vec::new();
        for n in others {
            let new = all_new || self.spoke.contains(n);
            let silent = self.linked.get(n).is_some_and(|since| now.duration_since(*since) >= WAIT);
            if new && self.told.remove(n) {
                out.push((n.clone(), false));
            } else if !new && silent && self.told.insert(n.clone()) {
                out.push((n.clone(), true));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(n: &[&str]) -> BTreeSet<String> {
        n.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn who_is_linked_and_says_nothing_is_an_older_one() {
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let mut o = Older::default();
        let all = set(&["new", "old", "far"]);
        o.leg_up("new", at(0));
        o.leg_up("old", at(0));
        o.spoke("new");
        assert!(o.news(&all, false, at(19)).is_empty(), "too soon to say");
        assert_eq!(o.news(&all, false, at(20)), vec![("old".to_owned(), true)], "and nothing of one that isn't linked");
        assert!(o.news(&all, false, at(30)).is_empty(), "once");
        // Its word was only late.
        o.spoke("old");
        assert_eq!(o.news(&all, false, at(31)), vec![("old".to_owned(), false)]);
        assert!(o.news(&all, false, at(90)).is_empty());
    }

    #[test]
    fn a_link_that_was_lost_begins_again_and_one_that_left_is_forgotten() {
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let mut o = Older::default();
        o.leg_up("old", at(0));
        o.leg_down("old");
        o.leg_up("old", at(15));
        o.leg_up("old", at(30)); // the same link on another path
        assert!(o.news(&set(&["old"]), false, at(34)).is_empty());
        assert_eq!(o.news(&set(&["old"]), false, at(35)), vec![("old".to_owned(), true)]);
        assert!(o.news(&set(&[]), false, at(36)).is_empty(), "it left");
        assert_eq!(o.news(&set(&["old"]), false, at(37)), vec![("old".to_owned(), true)], "and came back: said again");
        // Edge has heard from everybody that they are new.
        assert_eq!(o.news(&set(&["old"]), true, at(38)), vec![("old".to_owned(), false)]);
    }
}
