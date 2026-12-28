//! **One person, one chat** (0.7.8; the owner's ruling of 2026-12-23: "a
//! single chat with a person is the one chat", by construction).
//!
//! Two people can sit in more than one room of two: both open a chat before
//! either's invitation arrives; one of them starts over and comes back with a
//! new key; two devices of one person each open a chat while they are apart.
//! Until 0.7.7 each device REMEMBERED which of the rooms was the chat
//! (`pair/`) and which was not (`superseded/`), written by whoever acted
//! last, from what that device knew at that moment. On 2026-12-23 a second
//! device, minutes old, took a long dead invitation for the chat, remembered
//! that, and hid the real one for good.
//!
//! So nothing is remembered but one fact that never changes: "room R is a
//! room of two with P" (`pairgroup/R`), written once, when it is proven, and
//! exchanged between a person's own devices as a union. Which room is THE
//! chat is computed from it and from the held rows at every read, here, by
//! functions that know no clock, no store and no order of arrival. The same
//! facts give the same room on every device, and a wrong choice (rows still
//! missing) heals with the next row.
//!
//! - [`choose`]: the chat. Among the rooms both persons sit in now, the one
//!   FOUNDED LAST (then the greater id of the founding row). Founded last and not the lowest id:
//!   after Start over the old room shows both seated for ever, while one of
//!   them no longer has its key; every second time the lowest id would be
//!   that dead room (CIRISServer#1100).
//! - [`may_accept`]: whether an invitation of the other's may be accepted.
//!   It never decides which room is the chat.
//!
//! The messages of ALL these rooms are shown under the one chat
//! (`communities::messages`), so no choice can hide one.
//!
//! The Kernel proves the choice (`proofs/TwoRoom.lean`); when it ships it as
//! a call, this file goes away.

use std::cmp::Reverse;

/// One room of two with a person, as this device can tell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Room {
    /// The group id.
    pub id: String,
    /// The founding row's own `founded_at`, ms. `None`: the founding is not
    /// held here yet.
    pub founded_at_ms: Option<u64>,
    /// The founding row's id, hex; empty while it is not held. It breaks a
    /// tie of `founded_at` (agreed with the Kernel and Persist, 2026-12-23).
    pub founding: String,
    /// This person's voice is on the held roster, with a live key.
    pub mine: bool,
    /// Somebody else's voice is on the held roster, with a live key.
    pub theirs: bool,
    /// Another device of this person says both sit in it: its rows are on
    /// their way here.
    pub own_device_says_both: bool,
    /// THIS device founded it and no invitation of it into this room stands
    /// (none was ever signed, or every one ended unanswered), so the other
    /// person cannot come in. A room another own device founded is never this:
    /// this device cannot know what that one sent (the fault of 2026-12-23).
    pub gives_way: bool,
    /// Nobody in it moderates it any more (its founder left): nobody can come
    /// into it, and the two go on in a new one ([`super::moderators`],
    /// CIRISServer#1126). It stays the chat until there is one.
    pub locked: bool,
}

impl Room {
    /// Both persons sit in it, by the rows or by an own device's word.
    #[must_use]
    pub fn both(&self) -> bool {
        (self.mine && self.theirs) || self.own_device_says_both
    }

    /// Both sit in it and this device can use it now.
    #[must_use]
    pub fn usable(&self) -> bool {
        self.mine && self.theirs
    }
}

/// Who sits in a room of two besides the two.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Besides {
    /// Nobody.
    Nobody,
    /// A voice nobody is proven behind YET: a further voice of one of the two,
    /// or a third person. Until it is proven or gone nothing is written there,
    /// and no room is founded or accepted for the pair: one founded meanwhile
    /// would be founded last, and stay the chat for good (the Kernel,
    /// 2026-12-23).
    Unproven,
    /// Somebody proven to be neither. The room is no chat with one.
    Third,
}

/// Who sits in a room besides `me` and `other`, given the person proven behind
/// each voice of its member list. Two voices are the two, proven yet or not.
#[must_use]
pub fn besides(voices: impl Iterator<Item = Option<String>>, me: &str, other: &str) -> Besides {
    let behind: Vec<Option<String>> = voices.collect();
    if behind.len() <= 2 {
        Besides::Nobody
    } else if behind.iter().flatten().any(|p| p != me && p != other) {
        Besides::Third
    } else if behind.iter().any(Option::is_none) {
        Besides::Unproven
    } else {
        Besides::Nobody
    }
}

/// Which room is the chat with a person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Choice {
    /// Both sit in it. `write`: the room to write into now: this one, or,
    /// while its rows or its key are not here yet, the last founded one this
    /// device can use (the view shows both). `None`: there is none yet, and
    /// nothing else is opened meanwhile.
    Chat { id: String, write: Option<String> },
    /// Nobody but this person sits in it: an invitation into it is to go, or
    /// is under way.
    Half { id: String },
    /// There is no room of two with this person.
    None,
}

impl Choice {
    /// The room, if there is one.
    #[must_use]
    pub fn id(&self) -> Option<&str> {
        match self {
            Self::Chat { id, .. } | Self::Half { id } => Some(id),
            Self::None => None,
        }
    }
}

/// The order of the rooms both sit in: founded last wins, then the greater
/// id of the founding ROW (every device reads the same one). A founding not
/// held here yet counts as founded first; between two of those, the group id.
fn rank(r: &Room) -> (u64, &str, &str) {
    (r.founded_at_ms.unwrap_or(0), r.founding.as_str(), r.id.as_str())
}

/// **The chat with a person**: a function of `rooms` alone, whatever their
/// order.
#[must_use]
pub fn choose(rooms: &[Room]) -> Choice {
    if let Some(r) = rooms.iter().filter(|r| r.both()).max_by_key(|r| (!r.locked, rank(r))) {
        let write = rooms.iter().filter(|r| r.usable()).max_by_key(|r| (!r.locked, rank(r))).map(|r| r.id.clone());
        return Choice::Chat { id: r.id.clone(), write };
    }
    // Two own devices apart may each have founded one: the lowest id, as the
    // race with the other person is settled. Nobody can come into a locked one.
    match rooms.iter().filter(|r| r.mine).min_by_key(|r| (r.locked, r.id.as_str())) {
        Some(r) => Choice::Half { id: r.id.clone() },
        None => Choice::None,
    }
}

/// What becomes of a proven, standing invitation of the other person's into a
/// room of two.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Accept {
    /// Accept it.
    Yes,
    /// Its room lost a race long ago: both sat in another room already when,
    /// or before, it was founded. Dropped; it can never become the chat.
    LostTheRace,
    /// A room of this person's own is kept instead: the other side accepts
    /// into that one.
    OursIsKept,
    /// Its founding, or that of a room both sit in, is not held here: asked
    /// again when it is.
    NotYet,
}

impl Accept {
    /// It can never become the chat: a room of the two was kept, or won.
    #[must_use]
    pub fn is_overtaken(self) -> bool {
        matches!(self, Self::LostTheRace | Self::OursIsKept)
    }
}

/// Whether to accept the other's invitation into `id` (founded at
/// `founded_at_ms`), given the rooms of two with them. It must be proven and
/// STANDING (persist `proposal_reading`): a dead one is never asked about.
///
/// `sat_together_at_ms`: when the last room both sit in first held both of
/// them (its widening's own time).
///
/// - Both already sit in a room: only an invitation whose room was founded
///   AFTER that is a new beginning (they started over); any other lost a race.
///   The two times may be two people's clocks. No allowance is made for that: a
///   race's rooms are founded seconds apart, and the loser would come back in
///   by it.
/// - This person's own room waits for them: the LOWER id is kept on both sides,
///   the rule of 0.7.7, because a contact on an older release hides the other
///   one on their side. Only a room they cannot come into gives way
///   ([`Room::gives_way`], [`Room::locked`]), or the two would wait for each
///   other for ever.
/// - Otherwise: yes.
#[must_use]
pub fn may_accept(id: &str, founded_at_ms: Option<u64>, sat_together_at_ms: Option<u64>, rooms: &[Room]) -> Accept {
    let others = || rooms.iter().filter(|r| r.id != id);
    if others().any(|r| r.both() && !r.locked) {
        return match (founded_at_ms, sat_together_at_ms) {
            (Some(founded), Some(sat)) if founded > sat => Accept::Yes,
            (Some(_), Some(_)) => Accept::LostTheRace,
            _ => Accept::NotYet,
        };
    }
    let shut = |r: &Room| r.gives_way || r.locked;
    let own = others().filter(|r| r.mine).min_by_key(|r| (shut(r), r.id.as_str()));
    match own {
        Some(r) if !shut(r) && r.id.as_str() < id => Accept::OursIsKept,
        _ => Accept::Yes,
    }
}

/// The rooms, newest first, for the log: heads and facts, never a name.
#[must_use]
pub fn said(rooms: &[Room]) -> String {
    let mut v: Vec<&Room> = rooms.iter().collect();
    v.sort_by_key(|r| Reverse(rank(r)));
    v.iter()
        .map(|r| {
            format!(
                "{}[{}{}{}{}{}]",
                crate::connect_requests::short(&r.id),
                if r.mine { "me" } else { "-" },
                if r.theirs { "+them" } else { "" },
                if r.own_device_says_both { "+own-device-says-both" } else { "" },
                if r.gives_way { " no-invitation-of-ours-stands" } else { "" },
                if r.locked { " no-moderator" } else { "" },
            )
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn room(id: &str, at: u64) -> Room {
        Room { id: id.into(), founded_at_ms: Some(at), founding: format!("row-{id}"), mine: true, theirs: true, own_device_says_both: false, gives_way: false, locked: false }
    }
    fn half(id: &str, at: u64) -> Room {
        Room { theirs: false, ..room(id, at) }
    }
    fn chat(id: &str) -> Choice {
        Choice::Chat { id: id.into(), write: Some(id.into()) }
    }

    /// Every order of the same facts gives the same room.
    /// A third person in a room of two: never the chat. A voice nobody is
    /// proven behind yet is told apart from one: nothing is founded meanwhile.
    #[test]
    fn a_third_person_is_seen_and_a_slow_proof_is_no_third() {
        let v = |x: &[&str]| x.iter().map(|p| (!p.is_empty()).then(|| (*p).to_owned())).collect::<Vec<_>>().into_iter();
        assert_eq!(besides(v(&["me", "you"]), "me", "you"), Besides::Nobody);
        assert_eq!(besides(v(&["me", ""]), "me", "you"), Besides::Nobody, "two voices are the two, proven yet or not");
        assert_eq!(besides(v(&["me", "you", "you"]), "me", "you"), Besides::Nobody, "the other's second voice, after a new start");
        assert_eq!(besides(v(&["me", "you", ""]), "me", "you"), Besides::Unproven);
        assert_eq!(besides(v(&["me", "you", "eve"]), "me", "you"), Besides::Third);
        assert_eq!(besides(v(&["me", "", "eve"]), "me", "you"), Besides::Third, "a proven third settles it");
    }

    /// Two rooms founded in the same millisecond: the greater id of the
    /// founding ROW wins, not the group id people see.
    #[test]
    fn a_tie_is_broken_by_the_founding_row() {
        let mut a = room("a", 7);
        let mut z = room("z", 7);
        a.founding = "ff".into();
        z.founding = "01".into();
        assert_eq!(choose(&[a.clone(), z.clone()]).id(), Some("a"));
        assert_eq!(choose(&[z, a]).id(), Some("a"));
    }

    #[test]
    fn the_order_of_arrival_never_matters() {
        let all = [room("c", 10), room("a", 30), half("b", 90), room("d", 30)];
        let want = choose(&all);
        assert_eq!(want, chat("d"), "founded last, then the greater id; a half-open one never beats a full one");
        for i in 0..all.len() {
            for j in 0..all.len() {
                let mut v = all.to_vec();
                v.swap(i, j);
                assert_eq!(choose(&v), want);
                v.reverse();
                assert_eq!(choose(&v), want);
            }
        }
    }

    /// The field fault of 2026-12-23: room B is the chat; an old invitation
    /// into W is held on a device whose rows of B are not all here.
    #[test]
    fn a_second_device_never_takes_the_old_invitation_for_the_chat() {
        // B founded by the person's other device: half open as far as the
        // rows here go, and what was sent into it is unknown here.
        let b = half("b", 100);
        assert_eq!(may_accept("w", Some(101), None, std::slice::from_ref(&b)), Accept::OursIsKept);
        assert_eq!(choose(std::slice::from_ref(&b)), Choice::Half { id: "b".into() });
        // The own device says that both sit in B: it is the chat already.
        let told = Room { own_device_says_both: true, ..b };
        assert_eq!(choose(std::slice::from_ref(&told)), Choice::Chat { id: "b".into(), write: None });
        assert_eq!(may_accept("w", Some(101), None, std::slice::from_ref(&told)), Accept::NotYet);
        // The rows are here: W was founded before both sat in B.
        let full = room("b", 100);
        assert_eq!(may_accept("w", Some(101), Some(130), &[full]), Accept::LostTheRace);
    }

    /// The ids the other way round: the invitation's room is the lower. While
    /// nobody sits with us it is accepted (their side keeps the lower too);
    /// once both sit in ours it lost.
    #[test]
    fn with_the_ids_the_other_way_round_the_lower_is_kept_until_both_sit_together() {
        assert_eq!(may_accept("a", Some(101), None, &[half("b", 100)]), Accept::Yes);
        assert_eq!(may_accept("a", Some(101), Some(130), &[room("b", 100)]), Accept::LostTheRace);
    }

    /// Start over: they come back with a new key into a new room. The old one
    /// shows both for ever.
    #[test]
    fn after_a_start_over_the_new_room_is_the_chat_whatever_its_id() {
        for (old, new) in [("a", "z"), ("z", "a")] {
            let dead = room(old, 100);
            assert_eq!(may_accept(new, Some(500), Some(130), std::slice::from_ref(&dead)), Accept::Yes);
            assert_eq!(choose(&[dead.clone(), room(new, 500)]), chat(new));
            assert_eq!(choose(&[room(new, 500), dead]), chat(new));
        }
    }

    /// Both press at once: each side keeps the lower id, so one room gets both.
    #[test]
    fn a_race_ends_in_one_room() {
        let (mine, theirs) = (half("a", 10), half("b", 11));
        assert_eq!(may_accept("b", Some(11), None, std::slice::from_ref(&mine)), Accept::OursIsKept);
        assert_eq!(may_accept("a", Some(10), None, std::slice::from_ref(&theirs)), Accept::Yes);
    }

    /// A room of ours they cannot come into (no invitation ever left, or it
    /// ended unanswered) gives way to theirs, even when it is the lower; one
    /// they may still come into does not. Without it both wait for ever.
    #[test]
    fn a_room_they_cannot_come_into_gives_way() {
        let unheard = Room { gives_way: true, ..half("a", 10) };
        assert_eq!(may_accept("b", Some(11), None, std::slice::from_ref(&unheard)), Accept::Yes);
        assert_eq!(may_accept("b", Some(11), None, &[unheard, half("aa", 9)]), Accept::OursIsKept);
    }

    /// Two own devices apart each founded one, then they meet.
    #[test]
    fn two_half_open_rooms_of_one_person_become_one_choice() {
        assert_eq!(choose(&[half("m", 1), half("k", 2)]), Choice::Half { id: "k".into() });
        assert_eq!(choose(&[half("m", 1), half("k", 2), room("z", 0)]), chat("z"));
    }

    /// A room this person is no longer in is not the chat, and does not stand
    /// in the way of a new one.
    /// The founder left, and the one who stayed sits in a room nobody can come
    /// into any more (CIRISServer#1126), whichever id is the lower.
    #[test]
    fn a_room_without_a_moderator_gives_way_to_a_new_one() {
        for (old, new) in [("a", "b"), ("b", "a")] {
            let locked = Room { locked: true, ..half(old, 10) };
            assert_eq!(choose(std::slice::from_ref(&locked)), Choice::Half { id: old.into() }, "it stays the chat until there is another");
            // Whoever left opens the chat: their new room is accepted.
            assert_eq!(may_accept(new, Some(20), None, std::slice::from_ref(&locked)), Accept::Yes);
            // Whoever stayed did: the new one waits for the other.
            assert_eq!(choose(&[locked.clone(), half(new, 20)]), Choice::Half { id: new.into() });
            assert_eq!(choose(&[locked.clone(), room(new, 20)]), chat(new));
            // Both still sit in it and nobody moderates: the same.
            let both = Room { locked: true, ..room(old, 10) };
            assert_eq!(choose(std::slice::from_ref(&both)), chat(old));
            assert_eq!(may_accept(new, Some(20), Some(30), std::slice::from_ref(&both)), Accept::Yes);
            assert_eq!(choose(&[both, room(new, 5)]), chat(new), "whatever the clocks say");
        }
        // Both opened one at the same moment: the lower is kept, on both sides.
        let locked = Room { locked: true, ..half("a", 10) };
        assert_eq!(may_accept("c", Some(21), None, &[locked.clone(), half("b", 20)]), Accept::OursIsKept);
        assert_eq!(may_accept("b", Some(20), None, &[half("c", 21)]), Accept::Yes);
    }

    #[test]
    fn a_room_left_is_nothing() {
        let left = Room { mine: false, ..room("a", 100) };
        assert_eq!(choose(std::slice::from_ref(&left)), Choice::None);
        assert_eq!(may_accept("b", Some(200), None, &[left]), Accept::Yes);
    }

    /// The room is the chat and its key is not here yet: it is shown, and what
    /// is written goes into the last founded one this device can use.
    #[test]
    fn it_writes_where_it_can_until_the_key_is_here() {
        let told = Room { theirs: false, mine: false, own_device_says_both: true, ..room("new", 500) };
        assert_eq!(choose(&[room("old", 100), told.clone()]), Choice::Chat { id: "new".into(), write: Some("old".into()) });
        assert_eq!(choose(&[told]), Choice::Chat { id: "new".into(), write: None });
    }

    /// More facts move the choice only to a room both sit in, never away from
    /// one that still has both to a lesser one.
    #[test]
    fn the_choice_moves_only_up() {
        let mut held = vec![room("b", 100)];
        for extra in [half("z", 900), room("a", 50), Room { mine: false, ..room("y", 800) }] {
            held.push(extra);
            assert_eq!(choose(&held), chat("b"));
        }
        held.push(room("a2", 101));
        assert_eq!(choose(&held), chat("a2"));
    }
}
