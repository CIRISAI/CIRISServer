//! **Notifications: what this device shows and plays** (`FSD/NOTIFICATIONS.md`).
//!
//! The owner's ruling of 2026-12-30: sounds per person; ring, silent, do not
//! disturb; somebody who calls repeatedly gets through do not disturb; one rule
//! for every platform. So the settings lie in the node, per device, and the node
//! decides ([`Settings::decide`]). An app is told the answer and shows it.
//!
//! This file has no clock, no store and no network: the caller says what time it
//! is and what happened. Blocked people never come this far
//! ([`crate::peer_block`]).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// The word in `features` of `GET /v1/federation/conformance`: this node keeps the
/// settings and says `tell` with what it announces.
pub const FEATURE: &str = "self:notifications";
/// The same for `to_sign` among the events and `GET /v1/self/to-sign`.
pub const FEATURE_TO_SIGN: &str = "self:to-sign";
/// The version of the settings document.
pub const SETTINGS_V: u32 = 1;
/// A second call from the same person within this time gets through do not
/// disturb (the iPhone's own rule has the same three minutes).
pub const CALLS_AGAIN_WITHIN_MS: i64 = 3 * 60 * 1000;
/// Most people, and most rooms, with settings of their own.
const MOST_ENTRIES: usize = 2_000;
/// Most spans in the do-not-disturb schedule.
const MOST_SPANS: usize = 20;
/// The word for "no sound" where a mode would play one (vibration only).
const NO_SOUND: &str = "none";
const DEFAULT_SOUND: &str = "default";
const DAY_MIN: u16 = 24 * 60;

/// What happens when something comes in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// It rings, or makes its sound.
    Sound,
    /// It is shown, without sound or vibration.
    Silent,
    /// Nothing is shown outside the app.
    Off,
}

/// How messages, or calls, are told. A field left out takes the next more
/// general value.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct How {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<Mode>,
    /// A name from the list every app carries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sound: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vibrate: Option<bool>,
}

/// On until a time, or until it is turned off (`until_ms` null).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Until {
    #[serde(default)]
    pub until_ms: Option<i64>,
}

impl Until {
    fn holds(self, at_ms: i64) -> bool {
        self.until_ms.is_none_or(|t| at_ms < t)
    }
}

/// One person's own settings.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForPerson {
    #[serde(default)]
    pub messages: How,
    #[serde(default)]
    pub calls: How,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mute: Option<Until>,
    /// Gets through do not disturb.
    #[serde(default)]
    pub always: bool,
}

/// One room's own settings.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForRoom {
    #[serde(default)]
    pub messages: How,
    #[serde(default)]
    pub calls: How,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mute: Option<Until>,
}

/// A span of the schedule. It begins on each of `days` (1 is Monday, 7 is
/// Sunday) at `from`; where `to` is not later than `from` it ends the next day.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Span {
    pub days: Vec<u8>,
    pub from: String,
    pub to: String,
}

/// Do not disturb.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dnd {
    /// Turned on by hand.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub now: Option<Until>,
    #[serde(default)]
    pub schedule: Vec<Span>,
    /// This device's zone, as minutes ahead of UTC, for the schedule. The app
    /// states it and states it anew when it changes: a node inside a phone app
    /// cannot always read the zone. Null is the node's own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub utc_offset_min: Option<i32>,
    /// Somebody who calls again within [`CALLS_AGAIN_WITHIN_MS`] gets through.
    #[serde(default = "yes")]
    pub repeat_calls: bool,
}

fn yes() -> bool {
    true
}

impl Default for Dnd {
    fn default() -> Self {
        Self { now: None, schedule: Vec::new(), utc_offset_min: None, repeat_calls: true }
    }
}

/// Waking this device while CIRIS is closed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Push {
    #[serde(default)]
    pub on: bool,
}

/// The settings of this device, one document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub v: u32,
    /// Counts the changes. A change names the one it was made from.
    #[serde(default)]
    pub revision: u64,
    /// Notifications on this device at all. Off: nothing is shown outside the
    /// app, whatever else is set.
    #[serde(default = "yes")]
    pub on: bool,
    #[serde(default)]
    pub messages: How,
    #[serde(default)]
    pub calls: How,
    /// Contact requests: shown without a sound unless this says otherwise. They
    /// come from strangers, so they never wake a closed device.
    #[serde(default)]
    pub requests: How,
    #[serde(default)]
    pub people: BTreeMap<String, ForPerson>,
    #[serde(default)]
    pub rooms: BTreeMap<String, ForRoom>,
    #[serde(default)]
    pub dnd: Dnd,
    /// Says what [`Self::on`] says, for apps that have a second switch for it. There
    /// is one (the owner, 2027-01-01: "the one switch should do both"): whether a
    /// closed device is woken goes by `on` and by the address its app handed over.
    #[serde(default)]
    pub push: Push,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            v: SETTINGS_V,
            revision: 0,
            on: true,
            messages: How::default(),
            calls: How::default(),
            requests: How::default(),
            people: BTreeMap::new(),
            rooms: BTreeMap::new(),
            dnd: Dnd::default(),
            push: Push { on: true },
        }
    }
}

/// The time at this device, by its own clock and zone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Moment {
    pub at_ms: i64,
    /// 1 is Monday, 7 is Sunday.
    pub weekday: u8,
    /// Minutes since midnight.
    pub minute: u16,
}

impl Moment {
    /// `at_ms` as a clock shows it that is `utc_offset_min` ahead of UTC.
    #[must_use]
    pub fn at(at_ms: i64, utc_offset_min: i32) -> Self {
        let minutes = at_ms.div_euclid(60_000) + i64::from(utc_offset_min);
        let day = i64::from(DAY_MIN);
        // 1 January 1970 was a Thursday.
        let weekday = (minutes.div_euclid(day) + 3).rem_euclid(7) + 1;
        Self { at_ms, weekday: weekday as u8, minute: minutes.rem_euclid(day) as u16 }
    }
}

impl RangOut {
    /// By the word a ring's end carries (`call_ring_ended {why}`).
    #[must_use]
    pub fn of(why: &str) -> Self {
        match why {
            "answered" | "answered_elsewhere" => Self::Answered,
            "declined" => Self::Declined,
            _ => Self::Missed,
        }
    }
}

/// What came in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum What {
    Message,
    /// Somebody asks to be a contact.
    Request,
    /// One of the person's devices is to be taken off, or was.
    Removal,
    Call {
        /// The same person called shortly before ([`Rang::again`]).
        again: bool,
        /// The caller chose "Tell them, don't ring".
        quietly: bool,
    },
}

/// Something that came in, from whom and where.
#[derive(Clone, Copy, Debug)]
pub struct Event<'a> {
    pub what: What,
    /// The person, where this device knows whose key it is.
    pub person: Option<&'a str>,
    pub room: &'a str,
    /// A room of more than two.
    pub group: bool,
}

/// What the app does with it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Tell {
    /// Shown outside the app.
    pub show: bool,
    /// The sound's name; null is none.
    pub sound: Option<String>,
    pub vibrate: bool,
    /// It gets through do not disturb, which is on.
    pub through_dnd: bool,
}

impl Settings {
    /// Read a document an app sends: every field in its bounds, entries that say
    /// nothing left out.
    ///
    /// # Errors
    /// What is wrong with it, for the log and the developer.
    pub fn parse(body: &[u8]) -> Result<Self, String> {
        let mut s: Self = serde_json::from_slice(body).map_err(|e| e.to_string())?;
        s.check()?;
        s.people.retain(|_, p| *p != ForPerson::default());
        s.rooms.retain(|_, r| *r != ForRoom::default());
        s.push.on = s.on;
        Ok(s)
    }

    fn check(&self) -> Result<(), String> {
        if self.v != SETTINGS_V {
            return Err(format!("v is {}, this node reads {SETTINGS_V}", self.v));
        }
        if self.people.len() > MOST_ENTRIES || self.rooms.len() > MOST_ENTRIES {
            return Err(format!("more than {MOST_ENTRIES} people or rooms"));
        }
        let hows = [("messages", &self.messages), ("calls", &self.calls), ("requests", &self.requests)]
            .into_iter()
            .chain(self.people.values().flat_map(|p| [("people.messages", &p.messages), ("people.calls", &p.calls)]))
            .chain(self.rooms.values().flat_map(|r| [("rooms.messages", &r.messages), ("rooms.calls", &r.calls)]));
        for (field, how) in hows {
            if how.sound.as_deref().is_some_and(|s| !sound_name(s)) {
                return Err(format!("{field}.sound is not a sound's name"));
            }
        }
        for p in self.people.keys() {
            if ciris_verify_core::edition2::identity_ref_thumbprint(p).is_none() {
                return Err(format!("people: {p:?} is not an identity reference"));
            }
        }
        if let Some(r) = self.rooms.keys().find(|r| r.is_empty() || r.len() > 256 || !r.bytes().all(|b| b.is_ascii_graphic())) {
            return Err(format!("rooms: {r:?} is not a room's id"));
        }
        if self.dnd.schedule.len() > MOST_SPANS {
            return Err(format!("dnd.schedule has more than {MOST_SPANS} spans"));
        }
        if self.dnd.utc_offset_min.is_some_and(|m| !(-14 * 60..=14 * 60).contains(&m)) {
            return Err("dnd.utc_offset_min is minutes ahead of UTC".into());
        }
        for s in &self.dnd.schedule {
            if s.days.is_empty() || s.days.iter().any(|d| !(1..=7).contains(d)) {
                return Err("dnd.schedule.days are 1 (Monday) to 7 (Sunday), at least one".into());
            }
            if minute_of(&s.from).is_none() || minute_of(&s.to).is_none() {
                return Err("dnd.schedule: from and to are HH:MM".into());
            }
        }
        Ok(())
    }

    /// Whether do not disturb is on, by hand or by the schedule.
    #[must_use]
    pub fn dnd_on(&self, now: Moment) -> bool {
        self.dnd.now.is_some_and(|u| u.holds(now.at_ms)) || self.dnd.schedule.iter().any(|s| s.holds(now))
    }

    /// The spans of the schedule that hold at `now_ms` or begin within `ahead_min`,
    /// in ms, for whoever has to know them beforehand.
    #[must_use]
    pub fn scheduled_quiet(&self, now_ms: i64, utc_offset_min: i32, ahead_min: i64) -> Vec<(i64, i64)> {
        let (day, offset) = (i64::from(DAY_MIN), i64::from(utc_offset_min));
        let now = now_ms.div_euclid(60_000) + offset;
        let today = now.div_euclid(day);
        let mut out = Vec::new();
        for d in today - 1..=today + ahead_min / day + 1 {
            let weekday = ((d + 3).rem_euclid(7) + 1) as u8;
            for s in self.dnd.schedule.iter().filter(|s| s.days.contains(&weekday)) {
                let (Some(from), Some(to)) = (minute_of(&s.from), minute_of(&s.to)) else { continue };
                let from_at = d * day + i64::from(from);
                let to_at = d * day + i64::from(to) + if to > from { 0 } else { day };
                if to_at > now && from_at < now + ahead_min {
                    out.push(((from_at - offset) * 60_000, (to_at - offset) * 60_000));
                }
            }
        }
        out.sort_unstable();
        out
    }

    /// **The rule**, the only place it stands. In a chat of two the person's
    /// settings come before the general ones, in a group the room's do: a muted
    /// group stays muted whoever writes. A person's own sound is theirs in a
    /// group too, where the group makes a sound at all.
    #[must_use]
    pub fn decide(&self, e: Event<'_>, now: Moment) -> Tell {
        // Shown, without a sound: a day without an objection decides, so no setting
        // for messages hides it, and it wakes nobody at night.
        if e.what == What::Removal {
            return Tell { show: self.on, sound: None, vibrate: false, through_dnd: false };
        }
        let request = e.what == What::Request;
        let person = e.person.filter(|_| !request).and_then(|p| self.people.get(p));
        let room = self.rooms.get(e.room).filter(|_| e.group);
        let call = matches!(e.what, What::Call { .. });
        let general = match e.what {
            What::Message => &self.messages,
            What::Request | What::Removal => &self.requests,
            What::Call { .. } => &self.calls,
        };
        let of_person = person.map(|p| if call { &p.calls } else { &p.messages });
        let of_room = room.map(|r| if call { &r.calls } else { &r.messages });

        let own = if e.group { of_room } else { of_person };
        let mute = if e.group { room.and_then(|r| r.mute) } else { person.and_then(|p| p.mute) };
        let mut mode = if self.on { None } else { Some(Mode::Off) }
            .or(own.and_then(|h| h.mode))
            .or(general.mode)
            .unwrap_or(if request { Mode::Silent } else { Mode::Sound });
        if mode == Mode::Sound && (mute.is_some_and(|m| m.holds(now.at_ms)) || matches!(e.what, What::Call { quietly: true, .. })) {
            mode = Mode::Silent;
        }

        let mut through_dnd = false;
        if mode == Mode::Sound && self.dnd_on(now) {
            // Silenced on purpose: calling again does not undo that, in a group
            // neither.
            let silenced = person.is_some_and(|p| {
                p.mute.is_some_and(|m| m.holds(now.at_ms)) || p.calls.mode.is_some_and(|m| m != Mode::Sound)
            });
            let again = matches!(e.what, What::Call { again: true, .. }) && self.dnd.repeat_calls && !silenced;
            through_dnd = person.is_some_and(|p| p.always) || again;
            if !through_dnd {
                mode = Mode::Silent;
            }
        }

        let sounds = mode == Mode::Sound;
        let sound = of_person
            .and_then(|h| h.sound.as_deref())
            .or_else(|| of_room.and_then(|h| h.sound.as_deref()))
            .or(general.sound.as_deref())
            .unwrap_or(DEFAULT_SOUND);
        Tell {
            show: mode != Mode::Off,
            sound: (sounds && sound != NO_SOUND).then(|| sound.to_owned()),
            vibrate: sounds && own.and_then(|h| h.vibrate).or(general.vibrate).unwrap_or(true),
            through_dnd,
        }
    }
}

impl Span {
    fn holds(&self, now: Moment) -> bool {
        let (Some(from), Some(to)) = (minute_of(&self.from), minute_of(&self.to)) else { return false };
        let yesterday = if now.weekday == 1 { 7 } else { now.weekday - 1 };
        if from < to {
            return self.days.contains(&now.weekday) && (from..to).contains(&now.minute);
        }
        (self.days.contains(&now.weekday) && now.minute >= from) || (self.days.contains(&yesterday) && now.minute < to)
    }
}

/// `HH:MM` as minutes since midnight.
fn minute_of(s: &str) -> Option<u16> {
    let (h, m) = s.split_once(':')?;
    if h.len() != 2 || m.len() != 2 || !s.bytes().all(|b| b.is_ascii_digit() || b == b':') {
        return None;
    }
    let at = h.parse::<u16>().ok()? * 60 + m.parse::<u16>().ok().filter(|m| *m < 60)?;
    (at < DAY_MIN).then_some(at)
}

fn sound_name(s: &str) -> bool {
    (1..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

/// How a ring on this device ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RangOut {
    /// Nobody answered here or on another device, or the caller gave up.
    Missed,
    Declined,
    Answered,
}

#[derive(Clone, Debug)]
struct OneRing {
    room: String,
    /// The caller's key in that room.
    voice: String,
    call_id: [u8; 32],
    at_ms: i64,
    out: Option<RangOut>,
}

/// Who rang here in the last minutes: tells whether somebody calls AGAIN.
///
/// Kept by the caller's key in the room. Whose key that is may be learned only
/// after the ring, so it is asked for when the question is put.
#[derive(Debug, Default)]
pub struct Rang(Vec<OneRing>);

impl Rang {
    /// A call rings here. The same call heard again changes nothing.
    pub fn rings(&mut self, room: &str, voice: &str, call_id: [u8; 32], at_ms: i64) {
        self.0.retain(|r| (at_ms - r.at_ms).abs() <= CALLS_AGAIN_WITHIN_MS);
        if !self.0.iter().any(|r| r.call_id == call_id) {
            self.0.push(OneRing { room: room.to_owned(), voice: voice.to_owned(), call_id, at_ms, out: None });
        }
    }

    /// That ring is over. What was said first stands.
    pub fn over(&mut self, call_id: &[u8; 32], out: RangOut) {
        for r in self.0.iter_mut().filter(|r| r.call_id == *call_id && r.out.is_none()) {
            r.out = Some(out);
        }
    }

    /// Whether `call_id` is the same person calling again: another call of theirs
    /// rang here within [`CALLS_AGAIN_WITHIN_MS`] before it and was missed. One
    /// that was declined was heard, and one that still rings is the same attempt.
    /// `person` says whose key `(room, voice)` is, where that is known.
    #[must_use]
    pub fn again(&self, call_id: &[u8; 32], person: &dyn Fn(&str, &str) -> Option<String>) -> bool {
        let Some(this) = self.0.iter().find(|r| r.call_id == *call_id) else { return false };
        let who = person(&this.room, &this.voice);
        self.0.iter().any(|r| {
            r.call_id != *call_id
                && r.out == Some(RangOut::Missed)
                && (0..=CALLS_AGAIN_WITHIN_MS).contains(&(this.at_ms - r.at_ms))
                && ((r.room == this.room && r.voice == this.voice) || (who.is_some() && person(&r.room, &r.voice) == who))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOON: Moment = Moment { at_ms: 1_000_000, weekday: 3, minute: 12 * 60 };
    const CALL: What = What::Call { again: false, quietly: false };
    const AGAIN: What = What::Call { again: true, quietly: false };

    fn two(what: What) -> Event<'static> {
        Event { what, person: Some("ada"), room: "r2", group: false }
    }
    fn group(what: What) -> Event<'static> {
        Event { what, person: Some("ada"), room: "g", group: true }
    }
    fn mode(m: Mode) -> How {
        How { mode: Some(m), ..How::default() }
    }
    fn ada(s: &mut Settings) -> &mut ForPerson {
        s.people.entry("ada".into()).or_default()
    }
    fn dnd() -> Settings {
        Settings { dnd: Dnd { now: Some(Until { until_ms: None }), ..Dnd::default() }, ..Settings::default() }
    }
    fn loud(t: &Tell) -> bool {
        t.show && t.sound.is_some()
    }
    fn quiet(t: &Tell) -> bool {
        t.show && t.sound.is_none() && !t.vibrate
    }

    #[test]
    fn with_no_settings_everything_sounds() {
        let t = Settings::default().decide(two(CALL), NOON);
        assert_eq!(t, Tell { show: true, sound: Some("default".into()), vibrate: true, through_dnd: false });
        assert!(loud(&Settings::default().decide(Event { person: None, ..group(What::Message) }, NOON)));
    }

    #[test]
    fn a_person_comes_before_the_general_setting_in_a_chat_of_two() {
        let mut s = Settings { calls: mode(Mode::Silent), ..Settings::default() };
        assert!(quiet(&s.decide(two(CALL), NOON)));
        ada(&mut s).calls = How { mode: Some(Mode::Sound), sound: Some("bells".into()), vibrate: Some(false) };
        let t = s.decide(two(CALL), NOON);
        assert_eq!((t.sound.as_deref(), t.vibrate), (Some("bells"), false));
        assert_eq!(s.decide(two(What::Message), NOON).sound.as_deref(), Some("default"), "calls only");
        ada(&mut s).messages = mode(Mode::Off);
        assert!(!s.decide(two(What::Message), NOON).show);
    }

    #[test]
    fn a_silenced_group_is_silent_whoever_writes_and_a_persons_sound_goes_with_them() {
        let mut s = Settings::default();
        ada(&mut s).messages = How { mode: Some(Mode::Sound), sound: Some("bells".into()), vibrate: None };
        s.rooms.insert("g".into(), ForRoom { messages: How { sound: Some("wood".into()), ..How::default() }, ..ForRoom::default() });
        assert_eq!(s.decide(group(What::Message), NOON).sound.as_deref(), Some("bells"));
        assert_eq!(s.decide(Event { person: Some("bob"), ..group(What::Message) }, NOON).sound.as_deref(), Some("wood"));
        s.rooms.get_mut("g").unwrap().messages.mode = Some(Mode::Silent);
        assert!(quiet(&s.decide(group(What::Message), NOON)));
        assert!(loud(&s.decide(two(What::Message), NOON)), "the chat of two is another one");
    }

    #[test]
    fn a_mute_ends_at_its_time_or_when_it_is_turned_off() {
        let mut s = Settings::default();
        ada(&mut s).mute = Some(Until { until_ms: Some(NOON.at_ms + 1) });
        assert!(quiet(&s.decide(two(CALL), NOON)));
        assert!(loud(&s.decide(two(CALL), Moment { at_ms: NOON.at_ms + 1, ..NOON })));
        ada(&mut s).mute = Some(Until { until_ms: None });
        assert!(quiet(&s.decide(two(CALL), Moment { at_ms: i64::MAX, ..NOON })));
    }

    #[test]
    fn a_caller_who_does_not_want_to_ring_does_not() {
        assert!(quiet(&Settings::default().decide(two(What::Call { again: false, quietly: true }), NOON)));
    }

    #[test]
    fn do_not_disturb_lets_through_who_always_may_and_who_calls_again() {
        let mut s = dnd();
        assert!(quiet(&s.decide(two(CALL), NOON)));
        assert!(quiet(&s.decide(two(What::Message), NOON)));
        let t = s.decide(two(AGAIN), NOON);
        assert!(loud(&t) && t.through_dnd);
        s.dnd.repeat_calls = false;
        assert!(quiet(&s.decide(two(AGAIN), NOON)));
        ada(&mut s).always = true;
        assert!(s.decide(two(What::Message), NOON).through_dnd);
        assert!(!Settings::default().decide(two(AGAIN), NOON).through_dnd, "nothing to get through");
    }

    /// Calling again is for do not disturb, not against being silenced.
    #[test]
    fn somebody_silenced_on_purpose_does_not_get_through_by_calling_again() {
        for silence in [
            ForPerson { calls: mode(Mode::Silent), ..ForPerson::default() },
            ForPerson { calls: mode(Mode::Off), ..ForPerson::default() },
            ForPerson { mute: Some(Until { until_ms: None }), ..ForPerson::default() },
        ] {
            let mut s = dnd();
            s.people.insert("ada".into(), silence);
            assert_eq!(s.decide(two(AGAIN), NOON).sound, None);
            assert_eq!(s.decide(group(AGAIN), NOON).sound, None, "over a group neither");
        }
        let mut s = dnd();
        s.rooms.insert("g".into(), ForRoom { mute: Some(Until { until_ms: None }), ..ForRoom::default() });
        assert!(quiet(&s.decide(group(AGAIN), NOON)));
    }

    #[test]
    fn the_schedule_goes_over_midnight_and_belongs_to_the_day_it_began() {
        let mut s = Settings::default();
        s.dnd.schedule = vec![Span { days: vec![5], from: "22:00".into(), to: "07:00".into() }];
        let at = |weekday, h: u16, m: u16| s.dnd_on(Moment { at_ms: 0, weekday, minute: h * 60 + m });
        assert!(!at(5, 21, 59) && at(5, 22, 0) && at(6, 6, 59) && !at(6, 7, 0));
        assert!(!at(5, 3, 0), "Thursday's night is not in it");
        assert!(!at(6, 23, 0));
        s.dnd.schedule = vec![Span { days: vec![7], from: "20:00".into(), to: "08:00".into() }];
        assert!(s.dnd_on(Moment { at_ms: 0, weekday: 1, minute: 60 }), "Sunday's night ends on Monday");
        s.dnd.schedule = vec![Span { days: vec![2], from: "09:00".into(), to: "17:00".into() }];
        assert!(s.dnd_on(Moment { at_ms: 0, weekday: 2, minute: 9 * 60 }) && !s.dnd_on(Moment { at_ms: 0, weekday: 2, minute: 17 * 60 }));
        assert!(!s.dnd_on(Moment { at_ms: 0, weekday: 3, minute: 10 * 60 }));
        s.dnd.schedule = vec![Span { days: vec![2], from: "09:00".into(), to: "09:00".into() }];
        assert!(s.dnd_on(Moment { at_ms: 0, weekday: 3, minute: 8 * 60 }), "a whole day");
    }

    #[test]
    fn a_clock_reads_its_own_day_and_minute() {
        // 2026-12-30 23:30 UTC, a Wednesday.
        let at = 1_798_673_400_000;
        assert_eq!(Moment::at(at, 0), Moment { at_ms: at, weekday: 3, minute: 23 * 60 + 30 });
        assert_eq!(Moment::at(at, 60), Moment { at_ms: at, weekday: 4, minute: 30 });
        assert_eq!(Moment::at(at, -6 * 60), Moment { at_ms: at, weekday: 3, minute: 17 * 60 + 30 });
        assert_eq!(Moment::at(-60_000, 0), Moment { at_ms: -60_000, weekday: 3, minute: 23 * 60 + 59 });
    }

    #[test]
    fn a_contact_request_is_shown_without_a_sound_unless_wanted() {
        let mut s = Settings::default();
        let e = two(What::Request);
        assert!(quiet(&s.decide(e, NOON)));
        s.requests = How { mode: Some(Mode::Sound), ..How::default() };
        assert!(loud(&s.decide(e, NOON)));
        ada(&mut s).always = true;
        s.dnd.now = Some(Until { until_ms: None });
        assert!(quiet(&s.decide(e, NOON)), "what was set for a person is not for a request");
        s.requests.mode = Some(Mode::Off);
        assert!(!s.decide(e, NOON).show);
    }

    #[test]
    fn a_device_to_be_taken_off_is_told_whatever_is_set_for_messages() {
        let mut s = Settings { messages: mode(Mode::Off), requests: mode(Mode::Off), ..Settings::default() };
        s.dnd.now = Some(Until { until_ms: None });
        let quietly = Tell { show: true, sound: None, vibrate: false, through_dnd: false };
        assert_eq!(s.decide(Event { what: What::Removal, person: None, room: "", group: false }, NOON), quietly);
    }

    #[test]
    fn one_switch_stands_for_both() {
        let read = |t: &str| Settings::parse(t.as_bytes()).unwrap();
        assert!(read(r#"{"v":1}"#).push.on && read(r#"{"v":1,"on":true,"push":{"on":false}}"#).push.on);
        assert!(!read(r#"{"v":1,"on":false,"push":{"on":true}}"#).push.on);
        assert!(Settings::default().push.on);
    }

    #[test]
    fn switched_off_nothing_is_shown_whatever_else_is_set() {
        let mut s = Settings { on: false, requests: mode(Mode::Sound), ..Settings::default() };
        *ada(&mut s) = ForPerson { calls: mode(Mode::Sound), always: true, ..ForPerson::default() };
        for what in [AGAIN, CALL, What::Message, What::Request, What::Removal] {
            let t = s.decide(two(what), NOON);
            assert_eq!(t, Tell { show: false, sound: None, vibrate: false, through_dnd: false }, "{what:?}");
        }
        assert!(Settings::parse(br#"{"v":1}"#).unwrap().on, "on where nothing is said");
    }

    #[test]
    fn vibration_alone_is_possible() {
        let s = Settings { calls: How { sound: Some("none".into()), ..How::default() }, ..Settings::default() };
        assert_eq!(s.decide(two(CALL), NOON), Tell { show: true, sound: None, vibrate: true, through_dnd: false });
    }

    /// Ada's key is `a2` in the chat and `ag` in the group, Bob's `bg`.
    fn whose(_room: &str, voice: &str) -> Option<String> {
        match voice {
            "a2" | "ag" => Some("ada".into()),
            "bg" => Some("bob".into()),
            _ => None,
        }
    }

    #[test]
    fn calling_again_is_another_call_after_a_missed_one() {
        let (a, b) = ([1; 32], [2; 32]);
        let mut r = Rang::default();
        r.rings("r2", "a2", a, 0);
        r.rings("r2", "a2", a, 9_000);
        assert!(!r.again(&a, &whose), "one call rings on");
        r.rings("r2", "a2", b, 20_000);
        assert!(!r.again(&b, &whose), "the first still rings");
        r.over(&a, RangOut::Missed);
        assert!(r.again(&b, &whose));
        r.over(&b, RangOut::Missed);
        assert!(!r.again(&a, &whose), "a list read later says the same of the first call");
        for heard in [RangOut::Declined, RangOut::Answered] {
            let mut r = Rang::default();
            r.rings("r2", "a2", a, 0);
            r.over(&a, heard);
            r.over(&a, RangOut::Missed);
            r.rings("r2", "a2", b, 20_000);
            assert!(!r.again(&b, &whose), "{heard:?}, and its late end changes nothing");
        }
    }

    #[test]
    fn it_is_the_person_who_calls_again_not_the_room() {
        for (room, voice, again) in [("g", "ag", true), ("g", "bg", false), ("r2", "x", false), ("g", "x", false)] {
            let mut r = Rang::default();
            r.rings("r2", "a2", [1; 32], 0);
            r.over(&[1; 32], RangOut::Missed);
            r.rings(room, voice, [2; 32], 9_000);
            assert_eq!(r.again(&[2; 32], &whose), again, "{room} {voice}");
        }
        let mut r = Rang::default();
        r.rings("r9", "x", [1; 32], 0);
        r.over(&[1; 32], RangOut::Missed);
        r.rings("r9", "x", [2; 32], 9_000);
        assert!(r.again(&[2; 32], &whose), "one key is one person, known or not");
    }

    #[test]
    fn calling_again_counts_for_three_minutes() {
        for (gap, again) in [(CALLS_AGAIN_WITHIN_MS, true), (CALLS_AGAIN_WITHIN_MS + 1, false)] {
            let mut r = Rang::default();
            r.rings("r2", "a2", [1; 32], 0);
            r.over(&[1; 32], RangOut::Missed);
            r.rings("r2", "a2", [2; 32], gap);
            assert_eq!(r.again(&[2; 32], &whose), again, "{gap}");
        }
    }

    #[test]
    fn a_document_out_of_bounds_is_refused_and_an_empty_entry_left_out() {
        let ok = Settings::parse(br#"{"v":1,"revision":3,"rooms":{"g":{},"h":{"mute":{}}}}"#).unwrap();
        assert_eq!((ok.revision, ok.rooms.len(), ok.dnd.repeat_calls), (3, 1, true));
        assert_eq!(Settings::parse(&serde_json::to_vec(&ok).unwrap()).unwrap(), ok);
        for bad in [
            r#"{"v":2}"#,
            r#"{"v":1,"colour":"red"}"#,
            r#"{"v":1,"calls":{"mode":"loud"}}"#,
            r#"{"v":1,"calls":{"sound":"../x"}}"#,
            r#"{"v":1,"requests":{"sound":""}}"#,
            r#"{"v":1,"dnd":{"utc_offset_min":9000}}"#,
            r#"{"v":1,"people":{"ada":{"always":true}}}"#,
            r#"{"v":1,"rooms":{"a b":{"mute":{}}}}"#,
            r#"{"v":1,"dnd":{"schedule":[{"days":[],"from":"22:00","to":"07:00"}]}}"#,
            r#"{"v":1,"dnd":{"schedule":[{"days":[8],"from":"22:00","to":"07:00"}]}}"#,
            r#"{"v":1,"dnd":{"schedule":[{"days":[1],"from":"24:00","to":"07:00"}]}}"#,
            r#"{"v":1,"dnd":{"schedule":[{"days":[1],"from":"9:00","to":"07:60"}]}}"#,
        ] {
            assert!(Settings::parse(bad.as_bytes()).is_err(), "{bad}");
        }
    }
}
