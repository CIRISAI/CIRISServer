//! Who is really in a call, of those this device takes for attendees.
//!
//! Two of them may not be: the one who opened the call is named by its row and
//! may have left long ago, and the link to a device outlives its goodbye by
//! seconds, so whoever joins meanwhile finds it linked. Both stay attendees
//! (Edge is to reach them if they are there), but they do not count as people
//! in the call until something proves it: a stream of theirs, or their word.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// How long after the first stream of anybody one who was named still counts:
/// everybody's streams come together, once this device is let in.
pub(crate) const NAMED_COUNTS: Duration = Duration::from_secs(4);

/// Node → until when it counts without a proof; `None`: no end yet.
#[derive(Debug, Default)]
pub(crate) struct Unproven(BTreeMap<String, Option<Instant>>);

impl Unproven {
    /// Those a ring or the call's row named when this device joined.
    pub(crate) fn named(nodes: impl IntoIterator<Item = String>) -> Self {
        Self(nodes.into_iter().map(|n| (n, None)).collect())
    }

    /// There is a link to `node`, and nothing else is known of it.
    pub(crate) fn linked(&mut self, node: &str, now: Instant) {
        self.0.insert(node.to_owned(), Some(now));
    }

    /// `node` said that it is in the call.
    pub(crate) fn said(&mut self, node: &str) {
        self.0.remove(node);
    }

    /// A stream of `node` is there: so would be those of everybody else.
    pub(crate) fn bound(&mut self, node: &str, now: Instant) {
        self.0.remove(node);
        for until in self.0.values_mut() {
            until.get_or_insert(now + NAMED_COUNTS);
        }
    }

    /// Something shows that `node` is there, so a word can be expected of it.
    pub(crate) fn proven(&self, node: &str) -> bool {
        !self.0.contains_key(node)
    }

    pub(crate) fn counts(&self, node: &str, now: Instant) -> bool {
        !matches!(self.0.get(node), Some(Some(until)) if now >= *until)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn who_is_only_linked_or_named_is_not_in_the_call() {
        let t = Instant::now();
        let mut u = Unproven::named(["opener".to_owned()]);
        assert!(u.counts("opener", t + NAMED_COUNTS * 9), "not let in yet: nobody's stream is there");
        assert!(!u.proven("opener") && u.proven("bob"));
        u.linked("left", t);
        assert!(!u.counts("left", t));
        assert!(u.counts("stranger to it", t));
        u.bound("bob", t);
        assert!(u.counts("bob", t));
        assert!(u.counts("opener", t), "its stream may be a moment later");
        u.bound("bob", t + NAMED_COUNTS / 2);
        assert!(!u.counts("opener", t + NAMED_COUNTS), "the first stream started the clock");
        u.bound("opener", t + NAMED_COUNTS * 2);
        assert!(u.counts("opener", t + NAMED_COUNTS * 2) && u.proven("opener"), "it is there after all");
        u.said("left");
        assert!(u.counts("left", t + NAMED_COUNTS * 9));
    }
}
