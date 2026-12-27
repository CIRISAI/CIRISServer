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
//! | `target_bps` | what the app may encode at most, sound and pictures together, in its own bits (sealed and signed it is more on the line): the line's limit, and with somebody on an older wire in the call no more than is safe there; null: no limit |
//! | `path` | the worst among those in the call: `local` (nothing in between), `direct` (a direct link between two networks), `relayed`, `unknown` (the link does not tell; the two ends of one link can differ in it); null: nobody is linked |
//! | `shows` | what all the OTHER devices in the call can show, `[{codec, max_height}]`, each codec with the smallest height among them; null: nobody else is there |
//! | `silent` | how many of them have not said what they can show |
//!
//! Sending 4K means H.264 by the machine's hardware, and not every device can
//! show that. So each device says what its app can show ([`Show`]), to every
//! other one in the call, and the sender takes the best that all of them can.
//! It is what a device says of itself: a wish, nothing anybody checked.
//!
//! An app before 0.8.1 says nothing, and neither does one whose word is still
//! on its way. Such a silent one shows AV1; in which sizes, this node does not
//! know (`max_height` null when nobody named one). The app does, and `silent`
//! tells it to go by that. An app that overlooks `silent` still sends nobody a
//! codec they cannot show.
//!
//! `ready` and `target_bitrate` stay as they are for an app that does not read it.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Value};

/// From this size on a call is one of large frames (Edge 47.9.0: 8 MiB when
/// everybody is on it).
const LARGE_FROM: u64 = 4 << 20;
/// What arrives whole where somebody is on an older wire, whatever that wire's
/// own rule (1 MiB) says. Measured with one node on 0.7.9, 2026-12-25: frames of
/// 60 and 100 KB all, of 150 KB nine in ten, of 200 KB few.
const SMALL: u64 = 100_000;
/// What to send, sound and pictures together, with one on 0.7.9 in the call.
/// That node drops sound that comes 400 ms later than
/// the quickest did, and goes on doing so (CIRISEdge#1244): a line that is too
/// full makes the call silent there. And it does not say what arrives, so
/// nothing here would notice. These are the app's own bits, as everywhere in
/// `target_bps`: 50 kbit/s for the voice and 80 for the picture. On the line it
/// is 455 kbit/s then. Measured (CIRISServer#1147): safe from 0.5 Mbit/s up;
/// with 1.5 Mbit/s allowed it was silent there on a line of 3. It holds on every
/// path: a device dialled at its address over the internet is `local` too.
const OLDER_BPS: u64 = 130_000;
/// Somebody whose link has just come up has not said yet what their device
/// takes, and until then Edge gives the limit of an older one. In a call in
/// which all were new, only one that stays silent this long counts as older:
/// else every picture would shrink for a moment whenever somebody joins.
pub(crate) const UNSURE: std::time::Duration = std::time::Duration::from_secs(2);

/// With how many people an app does video that has not said a number. Until
/// 0.7.10 the node allowed no more, so none of them was ever tried with more,
/// and they do not go by `target_bps`, which a call of three needs.
pub(crate) const VIDEO_PEOPLE_UNSAID: usize = 2;

/// How a member is reached. The order is from best to worst.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Path {
    Local,
    Direct,
    Unknown,
    Relayed,
}

impl Path {
    /// Edge's word (`LegPath::as_str`); one it does not have today is unknown.
    fn of(edge: &str) -> Self {
        match edge {
            "neighbour" => Self::Local,
            "direct" => Self::Direct,
            "forwarded" => Self::Relayed,
            _ => Self::Unknown,
        }
    }
    const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Direct => "direct",
            Self::Unknown => "unknown",
            Self::Relayed => "relayed",
        }
    }
}

/// A codec an app can show, and up to which height (the picture's shorter side,
/// so one held upright counts the same).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Show {
    pub(crate) codec: &'static str,
    pub(crate) max_height: u32,
}

impl Show {
    /// The codecs there is a word for, best first.
    const CODECS: [&'static str; 2] = ["h264", "av1"];

    /// `None` for a codec this node has no word for, and for no height.
    pub(crate) fn new(codec: &str, max_height: u64) -> Option<Self> {
        let codec = Self::CODECS.into_iter().find(|c| *c == codec)?;
        let max_height = u32::try_from(max_height).unwrap_or(u32::MAX);
        (max_height > 0).then_some(Self { codec, max_height })
    }

    /// The list an app sends. One it names twice counts with the larger height;
    /// what is not known is left out. `None`: no list at all.
    pub(crate) fn list(v: &Value) -> Option<Vec<Self>> {
        let said = v.as_array()?.iter().filter_map(|s| Self::new(s["codec"].as_str()?, s["max_height"].as_u64()?));
        Some(Self::tidy(said))
    }

    /// One entry for each codec, best first.
    pub(crate) fn tidy(said: impl Iterator<Item = Self>) -> Vec<Self> {
        let mut by: BTreeMap<&'static str, u32> = BTreeMap::new();
        for s in said {
            let h = by.entry(s.codec).or_default();
            *h = s.max_height.max(*h);
        }
        Self::CODECS.into_iter().filter_map(|codec| by.get(codec).map(|h| Self { codec, max_height: *h })).collect()
    }
}

/// The limits of one call, as this device knows them now.
#[derive(Debug, Default)]
pub(crate) struct VideoLimits {
    /// The other devices in the call, by node.
    others: BTreeSet<String>,
    /// What each said it can show, and when it said so by its own clock.
    shows: BTreeMap<String, (u64, Vec<Show>)>,
    /// With how many people the app of each does video ([`Self::video_people`]),
    /// and when it said so.
    people: BTreeMap<String, (u64, Option<usize>)>,
    /// The largest frame everybody in the call takes, as Edge says it.
    most: Option<u64>,
    bps: Option<u64>,
    /// It may only be that somebody has not spoken yet ([`UNSURE`]).
    unsure: bool,
    /// How often that began.
    asked: u64,
    legs: BTreeMap<String, Path>,
    said: Option<Value>,
}

impl VideoLimits {
    /// Edge's `FrameLimit`: it comes when it is known and at every change.
    /// `Some`: large no more, for [`Self::settle`] after [`UNSURE`].
    #[must_use]
    pub(crate) fn frame(&mut self, most_bytes: u64) -> Option<u64> {
        let before = self.large();
        self.most = Some(most_bytes);
        if self.large() {
            self.unsure = false;
        } else if before {
            self.unsure = true;
            self.asked += 1;
            return Some(self.asked);
        }
        None
    }
    /// [`UNSURE`] is over since `asked` began: whoever is silent now is older.
    pub(crate) fn settle(&mut self, asked: u64) {
        if self.asked == asked {
            self.unsure = false;
        }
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

    /// Who else is in the call now. Its links come and go at other moments than
    /// the word of who is in it, so only those that are both count.
    pub(crate) fn others(&mut self, others: BTreeSet<String>) {
        self.others = others;
    }
    /// A device said what it can show. Words can overtake each other: the
    /// newest counts. Kept for one that is not in the call yet, too.
    pub(crate) fn heard(&mut self, node: &str, at_ms: u64, shows: Vec<Show>) {
        if self.shows.get(node).is_none_or(|(t, _)| *t < at_ms) {
            self.shows.insert(node.to_owned(), (at_ms, shows));
        }
    }

    /// With how many people the app of `node` does video; `None`: it has not
    /// said it.
    pub(crate) fn heard_people(&mut self, node: &str, at_ms: u64, people: Option<usize>) {
        if self.people.get(node).is_none_or(|(t, _)| *t < at_ms) {
            self.people.insert(node.to_owned(), (at_ms, people));
        }
    }

    /// The least number of people the apps of `others` do video with, of those
    /// that have said it, and whether all have. An older node says nothing, and
    /// neither does an app from before 0.8.2.
    pub(crate) fn video_people(&self, others: &BTreeSet<String>) -> (usize, bool) {
        others.iter().fold((usize::MAX, true), |(least, all), n| match self.people.get(n) {
            Some((_, Some(p))) => (least.min(*p), all),
            _ => (least, false),
        })
    }

    /// Every device in the call takes large frames.
    pub(crate) fn large(&self) -> bool {
        self.most.is_some_and(|m| m >= LARGE_FROM)
    }
    /// The largest frame that arrives with everybody, bytes.
    pub(crate) fn frame_budget(&self) -> u64 {
        let most = self.most.unwrap_or(SMALL);
        if self.large() { most } else { most.min(SMALL) }
    }

    /// What to send at most, bits a second. While nobody else is linked there is
    /// nothing to say about anybody's wire.
    fn target_bps(&self) -> Option<u64> {
        let old = (!self.large() && !self.unsure && self.path().is_some()).then_some(OLDER_BPS);
        match (self.bps, old) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// The worst path to one of the others; `None`: nobody is linked yet.
    fn path(&self) -> Option<Path> {
        self.legs.iter().filter(|(n, _)| self.others.contains(*n)).map(|(_, p)| *p).max()
    }

    /// How many others are silent, and what all of them can show.
    fn shared(&self) -> (usize, Value) {
        let said: Vec<&Vec<Show>> = self.others.iter().filter_map(|n| self.shows.get(n)).map(|(_, s)| s).collect();
        let silent = self.others.len() - said.len();
        if self.others.is_empty() {
            return (0, Value::Null);
        }
        let all: Vec<Value> = Show::CODECS
            .into_iter()
            .filter(|c| silent == 0 || *c == "av1")
            .filter_map(|codec| {
                let mut least: Option<u32> = None;
                for s in &said {
                    let h = s.iter().find(|s| s.codec == codec)?.max_height;
                    least = Some(least.map_or(h, |l| l.min(h)));
                }
                Some(json!({ "codec": codec, "max_height": least }))
            })
            .collect();
        (silent, Value::Array(all))
    }

    fn now(&self) -> Value {
        let (silent, shows) = self.shared();
        json!({
            "type": "video_limits",
            "large_frames": self.large(),
            "frame_budget_bytes": self.frame_budget(),
            "target_bps": self.target_bps(),
            "path": self.path().map(Path::as_str),
            "shows": shows,
            "silent": silent,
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
            json!({ "type": "video_limits", "large_frames": false, "frame_budget_bytes": 100_000, "target_bps": null, "path": null,
                    "shows": null, "silent": 0 })
        );
        assert!(l.news().is_none(), "nothing changed");
        l.leg_up("c", "forwarded");
        assert!(l.news().is_none(), "a link to one of the room who is not in the call");
        l.others(set(&["a", "b"]));
        assert_eq!(l.news().expect("two came")["silent"], 2);
        l.leg_up("a", "neighbour");
        assert_eq!(l.news().expect("a member")["path"], "local");
        l.leg_up("a", "neighbour");
        assert!(l.news().is_none(), "the same again");
        l.leg_up("b", "forwarded");
        assert_eq!(l.news().expect("another")["path"], "relayed", "the worst counts");
        l.leg_down("b");
        l.leg_up("b", "unknown");
        assert_eq!(l.now()["path"], "unknown", "no claim that a server is in between");
        l.leg_down("b");
        assert_eq!(l.news().expect("gone")["path"], "local");
        assert_eq!(l.now()["target_bps"], OLDER_BPS, "linked, and nobody says that all are new");
        assert!(l.frame(8 << 20).is_none());
        assert!(l.news().expect("all are new")["target_bps"].is_null());
        l.bitrate(Some(12_000_000));
        assert_eq!(l.news().expect("a limit")["target_bps"], 12_000_000);
        let asked = l.frame(970_752).expect("somebody came who may be an older one");
        assert_eq!(l.news().expect("no large frames at once")["target_bps"], 12_000_000, "and no smaller picture before it is known");
        l.settle(asked);
        assert_eq!(l.news().expect("an older one came")["target_bps"], OLDER_BPS, "the lower of the two");
        l.bitrate(Some(100_000));
        assert_eq!(l.news().expect("a line slower still")["target_bps"], 100_000);
        assert!(l.frame(8 << 20).is_none());
        l.bitrate(None);
        assert!(l.news().expect("no limit")["target_bps"].is_null());
    }

    /// Large only while everybody can; with an older one in the call what does
    /// arrive there, not what its rule allows.
    #[test]
    fn large_frames_come_and_go_with_who_is_in_the_call() {
        let mut l = VideoLimits::default();
        assert!(l.frame(8 << 20).is_none());
        let v = l.news().expect("all are new");
        assert_eq!((v["large_frames"].as_bool(), v["frame_budget_bytes"].as_u64()), (Some(true), Some(8 << 20)), "{v}");
        assert!(l.frame(970_752).is_some());
        let v = l.news().expect("an older one joined");
        assert_eq!((v["large_frames"].as_bool(), v["frame_budget_bytes"].as_u64()), (Some(false), Some(SMALL)), "{v}");
        assert!(l.frame(50_000).is_none(), "asked already");
        assert_eq!(l.news().expect("smaller still")["frame_budget_bytes"], 50_000);
    }

    /// Whoever joins has not spoken yet when the link comes up. Everybody's
    /// picture stays as it is, unless they stay silent.
    #[test]
    fn a_newcomer_shrinks_nobodys_picture() {
        let mut l = VideoLimits::default();
        l.others(set(&["a"]));
        l.leg_up("a", "direct");
        assert_eq!(l.now()["target_bps"], OLDER_BPS, "at the beginning of a call the small one holds at once");
        assert!(l.frame(8 << 20).is_none());
        l.others(set(&["a", "b"]));
        l.leg_up("b", "forwarded");
        let first = l.frame(970_752).expect("b has not spoken");
        assert!(l.now()["target_bps"].is_null());
        assert!(l.frame(8 << 20).is_none(), "b is new");
        l.others(set(&["a", "b", "c"]));
        l.leg_up("c", "forwarded");
        let second = l.frame(970_752).expect("c has not spoken");
        l.settle(first);
        assert!(l.now()["target_bps"].is_null(), "that was about b");
        l.settle(second);
        assert_eq!(l.now()["target_bps"], OLDER_BPS, "c is an older one");
        assert!(l.frame(8 << 20).is_none(), "c left");
        assert!(l.now()["target_bps"].is_null());
    }

    #[test]
    fn an_app_says_with_how_many_people_it_does_video() {
        let mut l = VideoLimits::default();
        assert_eq!(l.video_people(&set(&[])), (usize::MAX, true), "nobody else is there");
        let both = set(&["a", "b"]);
        l.heard_people("a", 5, Some(4));
        assert_eq!(l.video_people(&both), (4, false), "nothing came from b");
        l.heard_people("b", 5, None);
        assert_eq!(l.video_people(&both), (4, false), "its node spoke, its app did not");
        l.heard_people("b", 6, Some(3));
        assert_eq!(l.video_people(&both), (3, true), "the least of them");
        l.heard_people("b", 4, None);
        assert_eq!(l.video_people(&both), (3, true), "an older word that came later");
        assert_eq!(l.video_people(&set(&["a", "old"])), (4, false));
        assert_eq!(l.video_people(&set(&["a"])), (4, true), "it left");
    }

    fn set(n: &[&str]) -> BTreeSet<String> {
        n.iter().map(|s| (*s).to_owned()).collect()
    }
    fn list(v: Value) -> Vec<Show> {
        Show::list(&v).expect("a list")
    }

    #[test]
    fn an_apps_list_is_read_and_what_is_not_known_left_out() {
        let l = list(json!([
            { "codec": "av1", "max_height": 720 }, { "codec": "h264", "max_height": 1080 }, { "codec": "h264", "max_height": 2160 },
            { "codec": "h267", "max_height": 4320 }, { "codec": "av1" }, { "max_height": 3 }, 7, { "codec": "av1", "max_height": 0 }
        ]));
        assert_eq!(l, vec![Show { codec: "h264", max_height: 2160 }, Show { codec: "av1", max_height: 720 }]);
        assert_eq!(list(json!([])), vec![], "it can show nothing");
        assert!(Show::list(&json!({ "codec": "av1" })).is_none() && Show::list(&json!(null)).is_none());
    }

    /// The four cases as agreed with the app (2026-12-25).
    #[test]
    fn the_sender_hears_what_everybody_else_can_show() {
        let strong = || list(json!([{ "codec": "h264", "max_height": 2160 }, { "codec": "av1", "max_height": 720 }]));
        let weak = || list(json!([{ "codec": "av1", "max_height": 360 }]));
        let said = |l: &VideoLimits| {
            let v = l.now();
            (v["silent"].as_u64().unwrap_or(99), v["shows"].clone())
        };
        let mut l = VideoLimits::default();
        l.heard("new", 5, strong());
        assert_eq!(said(&l), (0, Value::Null), "nobody else is there yet");
        l.others(set(&["new"]));
        assert_eq!(said(&l), (0, json!([{ "codec": "h264", "max_height": 2160 }, { "codec": "av1", "max_height": 720 }])));
        l.others(set(&["old"]));
        assert_eq!(said(&l), (1, json!([{ "codec": "av1", "max_height": null }])), "AV1, in a size it did not name");
        l.others(set(&["old", "new"]));
        assert_eq!(said(&l), (1, json!([{ "codec": "av1", "max_height": 720 }])), "no H.264 with a silent one");
        l.others(set(&["old", "weak"]));
        l.heard("weak", 1, weak());
        assert_eq!(said(&l), (1, json!([{ "codec": "av1", "max_height": 360 }])));
        l.others(set(&["new", "weak"]));
        assert_eq!(said(&l), (0, json!([{ "codec": "av1", "max_height": 360 }])), "the smallest, and no codec one lacks");
        l.heard("weak", 2, list(json!([{ "codec": "h264", "max_height": 1080 }])));
        assert_eq!(said(&l), (0, json!([{ "codec": "h264", "max_height": 1080 }])), "its newest word");
        l.heard("weak", 1, weak());
        assert_eq!(said(&l), (0, json!([{ "codec": "h264", "max_height": 1080 }])), "an older one that came later");
        l.heard("new", 6, weak());
        assert_eq!(said(&l), (0, json!([])), "nothing fits everybody");
    }
}
