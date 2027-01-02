//! **The move into Persist's own store**, as the app is told of it (CIRISServer#1180,
//! CIRISPersist#1389). A store of an earlier release moves by itself inside the first
//! open, which waits for it: seconds on a phone, minutes with a big store.
//!
//! [`under_way`] is read from another thread meanwhile. [`refused`] names why a store
//! was not moved by what the person can do about it; the sentence is Persist's own and
//! goes into the log.

use ciris_persist::store::moving::look::Stop;
use ciris_persist::store::moving::over::{At, Refused};
use serde_json::{json, Value};

/// Where the move is that runs now. `None`: none runs.
///
/// `step` is one of `preparing`, `copying`, `checking` (the older store is the one in
/// use until the end of these), and `reading_back`, `emptying_the_old` (at a later
/// start: the new one is in use). `done` of `of` where there is a number.
#[must_use]
pub fn under_way() -> Option<Value> {
    ciris_persist::store::moving::under_way().map(said)
}

fn said(at: At) -> Value {
    let part = |step: &str, part: &str, done: u64, of: u64| json!({ "step": step, "part": part, "done": done, "of": of });
    match at {
        At::Beginning => json!({ "step": "preparing" }),
        At::Statements(n, of) => part("copying", "statements", n, of),
        At::Facts(n, of) => part("copying", "records", n, of),
        At::Asked(n) => json!({ "step": "checking", "part": "questions", "done": n }),
        At::Compared(n, of) => part("checking", "lines", n, of),
        At::Looking => json!({ "step": "reading_back" }),
        At::Emptying => json!({ "step": "emptying_the_old" }),
    }
}

/// Why this error is a store that was not moved: a `reason_id` by what helps, with the
/// numbers that belong to it. `None`: it is something else.
#[must_use]
pub fn refused(e: &anyhow::Error) -> Option<Value> {
    e.chain().find_map(|c| match c.downcast_ref::<ciris_persist::store::Error>() {
        Some(ciris_persist::store::Error::NotMoved(r)) => Some(why(r)),
        _ => None,
    })
}

fn why(r: &Refused) -> Value {
    match r {
        Refused::Stops(look) if look.stops.contains(&Stop::NoRoom) => {
            json!({ "reason_id": "store_move.no_room", "need_bytes": look.need, "free_bytes": look.free })
        }
        // The device's key store does not answer: it may at the next start.
        Refused::Stops(look) if look.stops.iter().any(|s| matches!(s, Stop::NoMaster(..))) => json!({ "reason_id": "store_move.key_store_silent" }),
        Refused::Full => json!({ "reason_id": "store_move.no_room", "need_bytes": null, "free_bytes": null }),
        Refused::InUse => json!({ "reason_id": "store_move.in_use" }),
        // Nothing is lost, and the next start goes on.
        Refused::Stopped | Refused::AfterTheChange(_) => json!({ "reason_id": "store_move.start_again" }),
        Refused::Damaged(rows) => json!({ "reason_id": "store_move.damaged", "rows": rows.len() }),
        Refused::FileDamaged(_) => json!({ "reason_id": "store_move.damaged", "rows": null }),
        Refused::Unclear(_) => json!({ "reason_id": "store_move.two_stores" }),
        Refused::Old(_) => json!({ "reason_id": "store_move.not_our_store" }),
        // A mistake of ours, or something nobody has thought of: the sentence is what helps.
        _ => json!({ "reason_id": "store_move.report_it" }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_place_of_the_move_has_its_word() {
        assert_eq!(said(At::Beginning), json!({ "step": "preparing" }));
        assert_eq!(said(At::Statements(3, 9)), json!({ "step": "copying", "part": "statements", "done": 3, "of": 9 }));
        assert_eq!(said(At::Compared(9, 9))["step"], "checking");
        assert_eq!(said(At::Emptying), json!({ "step": "emptying_the_old" }));
    }

    /// Through the context that the open puts around it.
    #[test]
    fn a_store_that_was_not_moved_is_known_by_its_kind_and_nothing_else_is() {
        let not_moved = |r| anyhow::Error::new(ciris_persist::store::Error::NotMoved(Box::new(r))).context("open the store");
        assert_eq!(refused(&not_moved(Refused::InUse)), Some(json!({ "reason_id": "store_move.in_use" })));
        assert_eq!(refused(&not_moved(Refused::Full)).unwrap()["reason_id"], "store_move.no_room");
        assert_eq!(refused(&not_moved(Refused::AfterTheChange(Box::new(Refused::Full)))).unwrap()["reason_id"], "store_move.start_again");
        assert_eq!(refused(&not_moved(Refused::Differs("a question", "a row".into()))).unwrap()["reason_id"], "store_move.report_it");
        assert_eq!(refused(&anyhow::anyhow!("the disk is gone")), None);
    }
}
