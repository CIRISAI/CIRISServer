# 0.7.7 package "rooms": report (#1071, #1072)

Nothing here was built or run (RULES.md); every claim below is from reading the code.

## 1. Per issue

### #1071: PARTLY

Leaving now always succeeds, but it is not yet "proven in the harness": nothing has been built or run.

**How a leave works now.**
- The room is marked left on this device (`left/{room}` in the node's sealed store) before anything else happens.
- From then on it is gone from the person's list (`rooms_of`), and its routes answer 404 `community.left`.
- The node stops claiming, granting or seating anything for that room's key: `Voices::all` leaves the room out, `on_propose` refuses, `call_seat` gives no seat.
- In a private room the resignation is signed by the room key this node already holds, so the person's own key is never needed.
- If the resignation cannot be signed yet, the answer is `state:"left_here"` and the mail pass signs it later (`finish_leaves`). The cases are: the room's rows still arriving, its member list undecided, the key not seated yet, or a public room with the person's key not open.

**State by state.**
- **Last member, founder, member with duties:** CC 3.1.3.2 says a resignation is never refused for leaving the group empty, so these sign like any member.
- **Device joined by the code:** its key signs as the person's voice, so the person's first device follows once that row reaches it. If the first device is then re-invited, its ended key is retired and a new one is minted (`seat_ended_here`).
- **Key not open on this device:** a private room needs no person key; a public room gives `left_here` and the resignation is signed when the key opens.
- **Other members offline:** the resignation is signed now, carried to them (outbox), and replicated when they reconnect.
- **Live call:** this node's call ends (`Calls::leave_room(room, "left")`). The others drop the leaver from the call when the resignation concludes (`close_ended` calls `roster_may_have_changed`).
- **Mid-seating:** answers left at once, never `community.seating`. The accepted invitation is dropped and the key accepts no further proposal. If the seat concludes anyway, the owed resignation is signed (retried for up to `PROPOSAL_TTL_MS`).
- **Room held only partly:** `left_here`, retried by the mail pass.
- **Pair room:** the pair is forgotten on the leaver's side.
- **Notes-to-self room:** left like any room; the next note founds a new self room (see Questions).
- **Repeated leave:** same answer again, with the same resignation row.
- **A removal naming your own key, or your own person:** treated as a leave.
- **Leave while another member's removal is pending:** nothing special; the resignation is independent of it.
- **A room you were only invited to:** declined with your key, or dropped locally if your key isn't open (nothing is owed; the proposal expires by itself).
- **Decline route with no key open:** answers 200 `declined_here`.

**Coming back.**
- A new invitation after a leave, a decline or an ended seat is held as a new invitation (CC 3.1.3.2: "asking again is a new proposal"). The node records the proposal it last answered (`inv_answered/{room}`) and holds any other one.
- Accepting retires the old key (kept as `left-voice/{room}/{key}`) and mints a new one (CC 3.1.3.2: a room key is never seated again).
- Before this change such invitations were silently dropped, and accepting would have reused the ended key.

**What remains.**
- The integrator's build, plus the test and harness runs.
- The feature word `room:leave_always` is NOT added; the issue says to add it once every scenario passes.
- The MLS group-seat code in `group_seats.rs` has no way to tell edge "no longer seated" for a room left. That edge call is probably owned by the calls package or edge.
- "Leaver's node offline" is modelled as the other member's node being down, because the harness cannot cut a node off while its API still answers.

### #1072: DONE in code, untested

All three ids are emitted with the app's own English (the literals in en.json):

- **`community.already_member` 409** on the invite routes (`…/members` and `…/invites`). It covers the caller themselves, a public roster person, or a private roster key whose binding this node opened.
- **`community.not_a_contact` 403** on the same routes, when the invitee is not one of the adder's contacts:
  - A contact is one in persist's `contacts_of` (CC 2.6.8) or in this node's dial hints, and not removed here.
  - If neither list can be read, nothing is refused.
- **`chat.not_a_member` 403** on the `/v1/chat/{id}/…` message and file routes (`room_as_chat_member`):
  - It applies when the room is held here and the caller is not seated, not still being seated, and has no leave or removal row.
  - `community.left` and `community.removed` keep their finer 404s.

App statuses checked against:
- `clienttree/x/client/shared/src/commonTest/.../CommunityRefusalTitleTest.kt:31-32` (403 `not_a_contact`, 409 `already_member`).
- `.../UserChatViewModelTest.kt:217,413` (403 `chat.not_a_member`).
- Cards: CSD-106 R3 (line 748), CSD-103 (line 667), CSD-091 (lines 217, 862).

No refusal site in `src/contacts_chat.rs` was involved; that file is untouched.

## 2. Files changed

- **`src/rooms/leave.rs`** (new): `LeftRoom`, `Leaving`, `leave_room`, `finish_leave`, `resign_owed`, `finish_leaves`, `rejoin_after_leave`, `seat_ended_here`, `decline_here`, `left_here`, `holds_room_key`, `own_key_in`, the `Voices` left/answered-proposal store, and one unit test.
- **`src/rooms.rs`:**
  - `mod leave;` plus its re-export.
  - `leave` split into `resign_as` (returns the row and the statement); `leave` stays as a thin wrapper.
  - `Voices::all` now leaves out left rooms; a new `all_with_left` keeps them.
  - `rooms_of` filters left rooms; `mail_pass_held` calls `finish_leaves`.
  - `hold_invitation` holds a new proposal; `answer` calls `rejoin_after_leave` on accept and records the answered proposal; `yield_invitation_answer` records it too.
  - `on_propose` refuses for a left room; `close_ended` calls `roster_may_have_changed`.
  - New `person_in_room` and `is_contact`.
- **`src/communities.rs`:**
  - `writer` split into `author` (the owner gate) plus the pen.
  - `room_as_member` and the new `room_as_chat_member` share `member_of`, which answers `community.left` from the local mark first.
  - The leave route rewritten (`leave_as`); a removal naming yourself leaves.
  - The #1072 checks in `invite`; chat routes switched to `room_as_chat_member`; `pending_gate` checks the local mark; one module doc table line.
- **`src/membership_invites.rs`:** a decline with no key open drops the invitation here and answers 200 `declined_here`. A delegate session cannot do this.
- **`src/rooms/group_seats.rs`:** `call_seat` gives no seat in a room left here.
- **`src/rooms/device_add.rs`:** `any_seated_device_pen` reads `all_with_left`.
- **`tests/rooms_private_two_node_v62.rs`:** the existing `a_private_room_across_two_nodes` now makes B a contact first (it would otherwise hit the new 403). Four new tests and helpers were added.
- **`tests/leaving_never_fails.rs`** (new test binary, single node).
- **`harness/scenarios_077/rooms_scenarios.py`** (new).

## 3. Tests written

**Unit test**
- `rooms::leave::tests::a_left_mark_reads_back_and_an_older_one_is_owed`: the mark round-trips; a mark missing the newer fields reads as still owed.

**`tests/leaving_never_fails.rs`** (no mesh)
- `the_last_member_and_founder_of_a_private_room_leaves`:
  - Leave answers 200 `left` with a row and `everywhere` true.
  - The room is gone from the list; GET of the room, GET of messages and a send answer 404 `community.left`.
  - A repeat gives the same row; a DELETE of your own key is a leave.
- `a_room_left_without_the_persons_key_is_gone_here_and_resigned_when_it_opens`:
  - A public room left with no key gives `left_here`, is gone from `rooms_of`, and its routes answer `community.left`.
  - `finish_leaves` with the key then gives `left` with a row.
- `a_room_nothing_of_which_is_held_is_not_found`: 404 `community.not_found`.
- `an_add_names_already_member_and_not_a_contact`: inviting yourself gives 409 `already_member` with the en.json text; a stranger gives 403 `not_a_contact` on both `/members` and `/invites`.

**`tests/rooms_private_two_node_v62.rs`** (mesh)
- `a_member_of_three_leaves_and_is_invited_back`:
  - The leave signs at once; A and C read two members, B's key gone.
  - A's later message opens on C and not on B's node.
  - The re-invite is held but not listed until B accepts.
  - Accepting needs C's voice; B comes back under a new key that is not the old one.
- `one_side_of_a_pair_leaves_and_is_invited_back`:
  - A reads one member; A's later message does not open on B's node.
  - Re-invited through POST `/v1/chat` into the same room, not listed until accepted.
  - B is seated again and the room reads as a pair again.
- `a_leave_while_the_seat_is_confirmed_takes_effect_at_once`:
  - The leave right after accepting answers 200 (`left` or `left_here`); the room is gone from the list.
  - A send answers 404 `community.left`, never `seating`.
  - After 60 s of mail, A's roster is 1 and the room never returns to B's list.
- `an_add_names_its_refusals_and_a_non_member_is_told`:
  - Inviting B gives 403 `not_a_contact`; after `address_to_contact` it gives 202.
  - B's read of the room it is only invited to gives 403 `chat.not_a_member` with the en.json text.
  - After seating, a second invite gives 409 `already_member`.

**Harness `rooms_scenarios.py`**

Every leave stage checks the same five things:
- the leave answers 200, at once, and a repeat answers 200 too;
- the leaver's list no longer shows the room, and its routes answer `community.left`;
- every other reachable member reads one member fewer and the leaver's key off its roster;
- the next message is written under a new epoch;
- invited again, the person holds a new invitation, has no room until they accept, and comes back under a new key.

Scenarios:
- `leave_room3`, `leave_pair`, `leave_decline`, `leave_seating`, `leave_others_offline`, `leave_device`.
- `leave_call`: also checks the call ends on the leaver's node.
- `leave_self_room`: the next note founds a new self room.
- `add_refusals`: `chat.not_a_member` 403 and `already_member` 409.

**Helpers or assumptions I could not check by reading**
- That `found` of a private room works with no mesh (`ensure_in_room_binding`'s error is tolerated).
- That `seats::group_view` presents a room from the invitation's carried founding alone. Both `chat.not_a_member` tests depend on it.
- That `contacts_of` answers Ok (or `list_dial_hints` does) on a fresh no-mesh node.
- That `address_to_contact(A→B)` concludes without B's rows.
- Harness timings.

## 4. New reason ids, routes, feature words, settings

**New ids emitted** (all already in the app's bundle; the integrator owes the localization check):
- `community.already_member` (409)
- `community.not_a_contact` (403)
- `chat.not_a_member` (403)

**Changed routes**
- POST `/v1/communities/{id}/leave` (owner session, never a delegate):
  - Answers 200 `{community_id, op:"leave", state, attestation_id|null, everywhere, message, waiting_on}`.
  - `state` is one of `left`, `left_here`, `declined`, `invitation_dropped`.
  - Answers 404 `community.not_found` only when nothing of the room is held here for the caller.
- DELETE `/v1/communities/{id}/members/{own room key or own person}`: the same leave.
- POST `/v1/self/invites/{room}/decline` with no key open: 200 `state:"declined_here"` (dropped here, unanswered).
- `/v1/chat/{id}/messages|files|…`: may now answer 403 `chat.not_a_member` where they answered 404 `community.not_found`.
- `/v1/chat/{id}/pending`: answers 404 `community.left` for a room left here.

**Feature words and settings:** none added.

## 5. Substrate calls added

- `ciris_persist::ask::person::contacts_of`: persist `src/ask/person.rs:1023` (`Contact.contact` at :760).
- `ciris_persist::federation::edition2::contact::list_dial_hints`: persist `src/federation/edition2/contact.rs:402` (`DialHints.identity` at :108).
- `rows::decode_statement`: persist `src/ask/rows.rs:89`, reading `AdmittedRow.asserted_at_ms` at `src/federation/edition2/door.rs:115`.
- Edge `SealedKv::get/put/delete/list`: edge `src/store_port/persist.rs:523/528/536/541`.
- `pr::resign` (an existing call, refactored only): persist `src/ask/produce.rs:844`.
- Constitution cited: `part_3_the_namespace.md` lines 385, 431, 1888 and 1890 (CC 3.1.3.2).

## 6. Edits outside my area

- None to `src/lib.rs`, `src/compose.rs`, `Cargo.toml` or workflows.
- `src/rooms/leave.rs` is mounted by `mod leave;` in `src/rooms.rs`.
- From `rooms.rs` I call two existing methods of `call_routes.rs` without changing that file: `Calls::leave_room(room, "left")` and `Calls::roster_may_have_changed`.
- What the calls package may still want:
  - An end reason of its own for a call ended by a room leave (today it shows as `call.end.hung_up`).
  - A way to remove this device's MLS group seat for a left room (`group_seats` never removes a seat).

## 7. Not verified

- Everything above: nothing was built or run.
- Persist accepts a resignation of the last member, or of the founder while others remain. CC 3.1.3.2 says it must; persist has `roster_last_founder`, which I did not trace into resignations.
- The other nodes admit a carried resignation row through `admit_carried`.
- A left room's room key no longer gets mail. This relies on `answer_for` no longer claiming it and the mail pass not opening for it.
- The new-invitation rule:
  - It compares proposal ids when this device recorded the one it answered.
  - It falls back to comparing the inviter's clock with the leaver's only for answers made by builds before this one.
- A local mark the sealed store fails to write is kept in process memory only, so it is lost on restart.
- The harness probe `HARNESS_PROBE_SELF_INVITE` will now get 409 `already_member`.

## 8. Questions

- **Leaving the notes-to-self room.** #1071 does not rule on it. I made it leave like any room: the old notes stop showing and the next note founds a new self room. Confirm, or rule otherwise.
- **Re-invites after a decline.** Following CC 3.1.3.2 ("asking again is a new proposal"), a new invitation after a decline is now shown. The app re-sends POST `/v1/chat` every 15 s while waiting, so a declined chat invitation could keep reappearing until block and moderation (#1035) are back. Keep this, or show a new proposal only after a leave?
- **"Leaver's node offline" in the harness.** The harness cannot cut a node off while its API answers. Is "the other member's node down" acceptable as the proof?
