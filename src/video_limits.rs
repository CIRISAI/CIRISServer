//! **What this device's app may send in a call, in one message** (CIRISServer#1127).
//!
//! 4K needs large frames, and large frames need the new wire at every device in
//! the call. The app should not have to put that together from a constant in
//! `ready`, the target bit rate and one `leg_up` for each member. So the frames
//! socket carries `video_limits`, first when the call is joined and again
//! whenever one of its values changes:
//!
//! | member | what |
//! |---|---|
//! | `large_frames` | every device in the call takes them; false until that is known |
//! | `frame_budget_bytes` | the largest single frame, a keyframe included, that everybody can take |
//! | `target_bps` | the line's limit; null: none |
//! | `path` | the worst among the members: `local` (nothing in between), `direct` (a direct link between two networks), `relayed`; null: nobody is linked |
//!
//! `ready` and `target_bitrate` stay as they are for an app that does not read it.

use std::collections::BTreeMap;

use serde_json::{json, Value};

/// From this size on a call is one of large frames (Edge 47.9.0: 8 MiB when
/// everybody is on it).
const LARGE_FROM: u64 = 4 << 20;
/// What arrives whole where somebody is on an older wire: measured, 2026-12-25:
/// 200 KB always, 300 KB never, whatever that wire's own rule (1 MiB) says.
const SMALL: u64 = 200_000;

/// How a member is reached. The order is from best to worst.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Path {
    Local,
    Direct,
    Relayed,
}

impl Path {
    /// Edge's word (`LegPath::as_str`); one it does not have today is the worst.
    fn of(edge: &str) -> Self {
        match edge {
            "neighbour" => Self::Local,
            "direct" => Self::Direct,
            _ => Self::Relayed,
        }
    }
    const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Direct => "direct",
            Self::Relayed => "relayed",
        }
    }
}

/// The limits of one call, as this device knows them now.
#[derive(Debug, Default)]
pub(crate) struct VideoLimits {
    /// The largest frame everybody in the call takes, as Edge says it.
    most: Option<u64>,
    bps: Option<u64>,
    legs: BTreeMap<String, Path>,
    said: Option<Value>,
}

impl VideoLimits {
    /// Edge's `FrameLimit`: it comes when it is known and at every change.
    #[allow(dead_code)] // the event comes with Edge 47.9.0
    pub(crate) fn frame(&mut self, most_bytes: u64) {
        self.most = Some(most_bytes);
    }
    /// The line's limit; `None`: there is none.
    pub(crate) fn bitrate(&mut self, bps: Option<u64>) {
        self.bps = bps;
    }
    pub(crate) fn leg_up(&mut self, node: &str, path: &str) {
        self.legs.insert(node.to_owned(), Path::of(path));
    }
    pub(crate) fn leg_down(&mut self, node: &str) {
        self.legs.remove(node);
    }

    fn now(&self) -> Value {
        let large = self.most.is_some_and(|m| m >= LARGE_FROM);
        json!({
            "type": "video_limits",
            "large_frames": large,
            "frame_budget_bytes": if large { self.most.unwrap_or(SMALL) } else { SMALL.min(self.most.unwrap_or(SMALL)) },
            "target_bps": self.bps,
            "path": self.legs.values().max().map(|p| p.as_str()),
        })
    }

    /// The message, when it says something new.
    pub(crate) fn news(&mut self) -> Option<Value> {
        let v = self.now();
        if self.said.as_ref() == Some(&v) {
            return None;
        }
        self.said = Some(v.clone());
        Some(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_is_said_once_and_again_when_something_changed() {
        let mut l = VideoLimits::default();
        let v = l.news().expect("the first");
        assert_eq!(
            v,
            json!({ "type": "video_limits", "large_frames": false, "frame_budget_bytes": 200_000, "target_bps": null, "path": null })
        );
        assert!(l.news().is_none(), "nothing changed");
        l.leg_up("a", "neighbour");
        assert_eq!(l.news().expect("a member")["path"], "local");
        l.leg_up("a", "neighbour");
        assert!(l.news().is_none(), "the same again");
        l.leg_up("b", "forwarded");
        assert_eq!(l.news().expect("another")["path"], "relayed", "the worst counts");
        l.leg_down("b");
        assert_eq!(l.news().expect("gone")["path"], "local");
        l.bitrate(Some(12_000_000));
        assert_eq!(l.news().expect("a limit")["target_bps"], 12_000_000);
        l.bitrate(None);
        assert!(l.news().expect("no limit")["target_bps"].is_null());
    }

    /// Large only while everybody can; with an older one in the call what does
    /// arrive there, not what its rule allows.
    #[test]
    fn large_frames_come_and_go_with_who_is_in_the_call() {
        let mut l = VideoLimits::default();
        l.frame(8 << 20);
        let v = l.news().expect("all are new");
        assert_eq!((v["large_frames"].as_bool(), v["frame_budget_bytes"].as_u64()), (Some(true), Some(8 << 20)), "{v}");
        l.frame(970_752);
        let v = l.news().expect("an older one joined");
        assert_eq!((v["large_frames"].as_bool(), v["frame_budget_bytes"].as_u64()), (Some(false), Some(200_000)), "{v}");
        l.frame(50_000);
        assert_eq!(l.news().expect("smaller still")["frame_budget_bytes"], 50_000);
    }
}
