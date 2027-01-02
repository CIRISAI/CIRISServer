//! What this device's app gets of the others in a call, and what is asked of edge for it.
//!
//! A person's sound and camera are one stream, and edge takes every stream of a call until
//! it is told something else. In a class of 50 whose app says nothing that would be 49
//! whole pictures, so in a call of more than [`CELL`] the smallest picture of each is asked
//! for. A shared screen is always taken whole unless the app says otherwise: small, it
//! can't be read.

use std::collections::HashMap;

use ciris_edge::call::auth::StreamKind;
use ciris_edge::call::cut::CELL;
use ciris_edge::call::types::{Layer, LayerPolicy, StreamId};

use crate::call_frames::CODEC_OPAQUE;

/// What the app wants of somebody.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Wanted {
    /// Sound and no picture at all.
    Sound,
    /// Sound, and the picture up to this size.
    UpTo(LayerPolicy),
}

impl Wanted {
    const SMALLEST: Self = Self::UpTo(LayerPolicy::BLINKING_DOT);

    /// `"audio_only"`, or `{max_spatial, max_temporal, max_quality}`.
    pub(crate) fn of(v: &serde_json::Value) -> Option<Self> {
        if v.as_str() == Some("audio_only") {
            return Some(Self::Sound);
        }
        let n = |k: &str| v.get(k).and_then(serde_json::Value::as_u64).and_then(|x| u8::try_from(x).ok());
        Some(Self::UpTo(LayerPolicy::upto(n("max_spatial")?, n("max_temporal")?, n("max_quality")?)))
    }

    /// As the app is told it: what it may send.
    pub(crate) fn said(self) -> serde_json::Value {
        match self {
            Self::Sound => serde_json::json!("audio_only"),
            Self::UpTo(p) => serde_json::json!({ "max_spatial": p.max_spatial, "max_temporal": p.max_temporal, "max_quality": p.max_quality }),
        }
    }

    /// Whether a frame of `codec_id` at `layer` goes to the app. Sound always does. An
    /// older node sends what nobody asked for, so this is looked at here too.
    pub(crate) fn admits(self, codec_id: u8, layer: Layer) -> bool {
        codec_id == CODEC_OPAQUE || self.for_edge().admits(layer)
    }

    fn for_edge(self) -> LayerPolicy {
        match self {
            Self::Sound => LayerPolicy::SOUND_ONLY,
            Self::UpTo(p) => p,
        }
    }
}

/// The streams of a call: the device each comes from, and what it is.
pub(crate) type Streams = HashMap<[u8; 32], (String, StreamKind)>;

/// What the app said, and what edge was last asked.
#[derive(Debug, Default)]
pub(crate) struct Wishes {
    by_device: HashMap<String, Wanted>,
    others: Option<Wanted>,
    asked: HashMap<[u8; 32], Wanted>,
}

impl Wishes {
    /// The app wants `wanted` of these devices; what it said of the others stays.
    pub(crate) fn of_some(&mut self, devices: &[String], wanted: Wanted) {
        self.by_device.extend(devices.iter().map(|d| (d.clone(), wanted)));
    }

    /// The whole of what the app shows: what it said before is over.
    pub(crate) fn of_all(&mut self, by_device: HashMap<String, Wanted>, others: Option<Wanted>) {
        (self.by_device, self.others) = (by_device, others);
    }

    /// What goes to the app of a stream of `device` in a call of `people` devices.
    /// `None`: everything.
    pub(crate) fn of(&self, device: &str, kind: StreamKind, people: usize) -> Option<Wanted> {
        match self.by_device.get(device) {
            Some(w) => Some(*w),
            None if kind == StreamKind::Share => None,
            None => self.others.or((people > CELL).then_some(Wanted::SMALLEST)),
        }
    }

    /// Ask edge (`ask`, which answers whether it took it) for what is wanted now of each
    /// stream where that is not what was last asked.
    pub(crate) fn ask(&mut self, streams: &Streams, people: usize, mut ask: impl FnMut(StreamId, Option<LayerPolicy>) -> bool) {
        self.asked.retain(|s, _| streams.contains_key(s));
        for (s, (device, kind)) in streams {
            let wanted = self.of(device, *kind, people);
            if wanted == self.asked.get(s).copied() || !ask(StreamId(*s), wanted.map(Wanted::for_edge)) {
                continue;
            }
            match wanted {
                Some(w) => self.asked.insert(*s, w),
                None => self.asked.remove(s),
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const SIZE: LayerPolicy = LayerPolicy::upto(1, 2, 0);

    /// Until 2027-01-02 a viewer who asked for sound only was given the smallest picture,
    /// and an app that sends one size sends no other.
    #[test]
    fn audio_only_lets_sound_through_and_no_picture() {
        let sound = Wanted::of(&json!("audio_only")).unwrap();
        assert!(sound.admits(CODEC_OPAQUE, Layer::BASE));
        assert!(!sound.admits(1, Layer::BASE), "the smallest picture is a picture");
        assert_eq!(sound.for_edge(), LayerPolicy::SOUND_ONLY);
        let small = Wanted::of(&json!({"max_spatial": 0, "max_temporal": 1, "max_quality": 0})).unwrap();
        assert!(small.admits(1, Layer::BASE) && small.admits(CODEC_OPAQUE, Layer::BASE));
        assert!(!small.admits(1, Layer { spatial: 1, temporal: 0, quality: 0 }));
        assert!(Wanted::of(&json!("quiet")).is_none() && Wanted::of(&json!({"max_spatial": 1})).is_none());
        for w in [sound, small] {
            assert_eq!(Wanted::of(&w.said()), Some(w));
        }
    }

    #[test]
    fn who_says_nothing_gets_everything_in_a_small_call_and_small_pictures_in_a_large_one() {
        let w = Wishes::default();
        assert_eq!(w.of("a", StreamKind::Media, CELL), None);
        assert_eq!(w.of("a", StreamKind::Media, CELL + 1), Some(Wanted::SMALLEST));
        assert_eq!(w.of("a", StreamKind::Share, CELL + 1), None, "a small screen can't be read");
    }

    #[test]
    fn the_whole_grid_replaces_what_was_said_and_one_person_changes_only_theirs() {
        let mut w = Wishes::default();
        w.of_some(&["a".into(), "b".into()], Wanted::Sound);
        w.of_all(HashMap::from([("c".to_owned(), Wanted::UpTo(SIZE))]), Some(Wanted::Sound));
        assert_eq!(w.of("c", StreamKind::Media, 50), Some(Wanted::UpTo(SIZE)));
        assert_eq!(w.of("a", StreamKind::Media, 50), Some(Wanted::Sound), "one of the others now");
        w.of_some(&["a".into()], Wanted::UpTo(SIZE));
        assert_eq!(w.of("a", StreamKind::Media, 50), Some(Wanted::UpTo(SIZE)));
        assert_eq!(w.of("c", StreamKind::Media, 50), Some(Wanted::UpTo(SIZE)));
        w.of_all(HashMap::new(), None);
        assert_eq!(w.of("a", StreamKind::Media, 3), None, "and everything again");
    }

    /// Each change is asked once, one that edge did not take is asked again, and a call
    /// that grows past a cell asks for small pictures by itself.
    #[test]
    fn edge_is_asked_where_something_changed() {
        let streams = Streams::from([([1; 32], ("a".to_owned(), StreamKind::Media)), ([2; 32], ("a".to_owned(), StreamKind::Share))]);
        let mut w = Wishes::default();
        let asks = |w: &mut Wishes, people: usize, takes: bool| {
            let mut out = Vec::new();
            w.ask(&streams, people, |s, cap| {
                out.push((s.0[0], cap));
                takes
            });
            out
        };
        assert!(asks(&mut w, 3, true).is_empty(), "edge takes everything by itself");
        assert_eq!(asks(&mut w, CELL + 1, false), [(1, Some(LayerPolicy::BLINKING_DOT))]);
        assert_eq!(asks(&mut w, CELL + 1, true), [(1, Some(LayerPolicy::BLINKING_DOT))], "it wasn't taken");
        assert!(asks(&mut w, CELL + 1, true).is_empty());
        w.of_all(HashMap::new(), Some(Wanted::Sound));
        assert_eq!(asks(&mut w, CELL + 1, true), [(1, Some(LayerPolicy::SOUND_ONLY))]);
        w.of_all(HashMap::new(), None);
        assert_eq!(asks(&mut w, 3, true), [(1, None)], "the whole picture again");
        assert!(asks(&mut w, 3, true).is_empty());
    }
}
