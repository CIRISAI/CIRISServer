# 0.7.7 package "rooms": report (#1071, #1072)

Second round (after the lead's rulings of 2026-12-22, on top of commit
74ad21d1). It changes four things:

- the notes-to-self room;
- an invitation after a decline;
- a harness scenario that cuts every link of the leaver's node;
- the consequence of the MLS group-seat gap, with the ask for Edge.

The sections below are the whole report, updated.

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
- **Notes-to-self room (ruling):** the leave answers 200 `state:"own_notes"` and changes nothing. There is nobody to leave, and hiding a person's notes is a loss they did not ask for. It applies to the leave route and to a removal naming your own key; deleting notes has its own routes.
- **Repeated leave:** same answer again, with the same resignation row.
- **A removal naming your own key, or your own person:** treated as a leave.
- **Leave while another member's removal is pending:** nothing special; the resignation is independent of it.
- **A room you were only invited to:** declined with your key, or dropped locally if your key isn't open (nothing is owed; the proposal expires by itself).
- **Decline route with no key open:** answers 200 `declined_here`.

**Coming back.**
- One rule decides whether an invitation is shown: `invitation_held` in `src/rooms/leave.rs`, called only from `hold_invitation`. Following the lead's ruling, a new proposal is shown:
  - after a leave;
  - after the person's seat ended otherwise (another device's leave, a removal);
  - after an invitation that was never answered and ran out.
- It is NOT shown from an inviter the person declined in that room. A decline records the inviter in `inv_declined/{room}`. That covers the decline route, a leave of an invitation-only room, and `declined_here` with no key open. Accepting any invitation to the room clears it.
- The comment on the rule says it is to be revisited when block is served (CIRISServer#1035).
- **What tells "the same proposal sent again" from "a new proposal", in the rows.** Only the `membership:proposal:v1` row id: `RowId::of_statement` of the proposal statement the invitation envelope carries.
  - The same proposal sent again (the envelope redelivered, or passed by the person's other device) carries the same signed statement, so the same row id.
  - A new ask is a new statement with its own `asserted_at` and `expires_at`, so a new row id. Persist's `propose_member` is called on every `invite_with`, and POST `/v1/chat`'s re-ask (the app repeats it every 15 s while waiting) mints a new proposal row each time.
  - Nothing else in the rows marks an ask as "again": no counter, and no reference to the earlier proposal.
  - So CC 3.1.3.2's "asking again is a new proposal" holds at the row level. Today's rule overrides it for a declined inviter on this device only. When block lands, the decline exception should become "a blocked inviter is not shown", and a plain decline should show a new proposal again.
- The node records the proposal it last answered (`inv_answered/{room}`).
- Accepting retires the old key (kept as `left-voice/{room}/{key}`) and mints a new one (CC 3.1.3.2: a room key is never seated again).
- Before this change such invitations were silently dropped, and accepting would have reused the ended key.

**What remains.**
- The integrator's build, plus the test and harness runs.
- The feature word `room:leave_always` is NOT added; the issue says to add it once every scenario passes.
- The MLS group-seat code in `group_seats.rs` has no way to tell edge "no longer seated" for a room left. That edge call is probably owned by the calls package or edge.
- The issue's offline case is now written: `leave_cut_off` on `wired-pair-hidden`. It cuts every wire of the leaver's node with `WireLink.drop(hold)` while the API answers: TCP is closed and refused, and UDP (punched paths included) is dropped. Nothing is missing from the wire stages for this case. Two small limits, both handled:
  - `drop` cuts for a fixed `hold` and has no "restore now", so the stage cuts for 45 s and waits the rest out.
  - Only a fully wired topology guarantees no path bypasses the wires; `wired-pair-hidden` is one, with every node hidden and wired.
  The simpler `leave_others_offline` scenario stays.
- MLS group seat: see section 9 for the consequence and the ask for Edge.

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

**Unit tests**
- `rooms::leave::tests::a_left_mark_reads_back_and_an_older_one_is_owed`: the mark round-trips; a mark missing the newer fields reads as still owed.
- `rooms::leave::tests::a_new_proposal_is_held_except_from_a_declined_inviter`: both sides of the ruling.
  - Shown: a first invitation; one after an invitation that ran out; a new proposal after a leave; after a leave that followed a decline; after a seat ended on another device; another inviter after a decline; an older build's answer with a proposal signed after the leave.
  - Not shown: the same proposal again; a declined inviter's new proposal; while a live seat is held; an older build's answer with a proposal signed before the leave.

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
- `the_persons_own_notes_room_is_not_left`: a leave of the self room gives 200 `own_notes` with no row; the room is still listed and readable; a DELETE of your own key gives `own_notes` too; no leave is marked.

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
- `a_declined_inviter_is_not_shown_again`: B declines A's invitation (HTTP). A's new proposal reaches B's node, and within 45 s it is not held and gives no room. The other side, a new proposal after a leave being shown, is proved by the two `…_is_invited_back` tests and the unit test.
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
- `leave_room3`, `leave_pair`, `leave_seating`, `leave_others_offline`, `leave_device`.
- `leave_cut_off` (`wired-pair-hidden`): every wire of B's node is cut (B's API still answers).
  - B leaves: 200 at once, and the room is gone from B's list.
  - A still reads two members while the cut holds; if not, the step fails as "the cut did not hold".
  - When the links return, A reads B gone, B's key is off A's roster, and the keys turn.
  - A invites B again, and B comes back under a new key.
- `leave_decline`: B declines, then A asks again; the new invitation must NOT be shown within 40 s.
- `leave_call`: also checks the call ends on the leaver's node.
- `leave_self_room`: a leave of the notes room answers 200 `own_notes`, and the note and the room are still there.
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
  - `state` is one of `left`, `left_here`, `declined`, `invitation_dropped`, `own_notes`.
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

The three earlier questions are ruled and applied:
- the own notes room answers `own_notes` and changes nothing;
- a declined inviter is not shown again until block is served;
- the leaver-cut-off scenario is written.

No open questions.

## 9. The MLS group seat of a room left: consequence today, and the ask for Edge

**What the server does.**
- `group_seats::tell_seat` installs this device's seat in a room's MLS groups (`MeshHandle::mls_install_seat`) and reports roster heads (`mls_note_roster`).
- Edge offers no call that takes a seat back out. Its MLS API, edge `src/mesh/node.rs:7337-7420`, has install_seat, start_chat_group, accept_invitation, readd, ask_again and note_roster; nothing that removes a seat or leaves a group.
- Before this work a seat that ended was only dropped from the server's own `told` map ("edge reads a removal from the rows").
- After a leave the room is left out of `Voices::all`, so it is never told again. After a restart, the left room's seat is not re-supplied to edge, because the host re-supplies seats at every start.

**Consequence until the node restarts** (read from the code, not run):
1. Edge still holds this device's installed seat for the room: the room key's signer, and the X-Wing secret its Welcomes open with.
2. Edge keeps putting this device's KeyPackages for the room at the other members' nodes. Edge's own doc says it puts them "for every room whose seat … the host told it".
3. While the resignation is owed (`left_here`), the leaver's key is still on the others' rosters. A member who opens a call then may add the leaver's device from one of those KeyPackages. The leaver's edge would accept the Welcome and hold that call group's epoch secrets. The server never joins the leaver to the call: `call_seat` gives no seat for a room left, and the call routes need it. So no media flows to the leaver's node, but the group's secrets sit in its MLS state.
4. Once the resignation is read by the others, their `mls_note_roster` lists the leaver as removed, and their runtimes commit the leaf out after the removal window. Until that Commit, the leaver's edge keeps the current epoch of any group it was in.
5. Chat messages do not depend on this. Room chat is sealed under the room-key epochs, which close on the resignation (`close_ended`) and are never granted to the leaver again.

Whether point 2 still runs after the leaver's key leaves the roster, and whether edge drops the leaver's seat by itself on reading its own resignation, I could not settle from the edge source in the time.

**Ask for Edge (as it stands, to forward):**

> Edge 47.x: a way for the host to take a device's MLS seat out of a room it left.
>
> `MeshHandle::mls_leave_seat(room: &str) -> Result<(), MlsWireError>`
>
> Called when the person leaves a room on this device (CIRISServer#1071: "a person can always leave a room"). It must:
> 1. drop this device's installed seat for `room` (the signer and the Welcome secret), and keep that across a restart: whatever the sealed MLS state "still owes from before a restart" for the room is not placed again;
> 2. stop minting and putting KeyPackages for `room`, and withdraw the unused ones already put at other members' nodes (or say that they expire, and when);
> 3. delete the local state of every MLS group of the room (its chat group and its call groups: epoch secrets and the tree) and ignore later Welcomes and Commits for the room;
> 4. optionally, send this leaf's own Remove proposal into each group it is in, so the others commit it out at once rather than when the resignation row reaches them.
>
> If edge already drops the seat on reading the device's own resignation or removal row, say so and on which row, and the host will rely on that; a leave whose resignation is not signed yet (the device cut off) still needs the call above.

## Round 2 (branch `wip/077/rooms-2`, on bd41528b)

**Failure:** `one_side_of_a_pair_leaves_and_is_invited_back`, step 7: "A never seated B again" (`rooms_private-run1.log`, line 742).

### Where the second seating stops (A's notes, quoted)

Every step of the second seating happened on A, up to and including the widening:

- The invitation and its proposal: "invitation f6e402ec… carries proposal 65e46ee7…".
- The new room key's claim: "binding claim heard: …q3s_jd… claims …ypIAY0…".
- A's proposal of the new key: "proposal 69702945… of room key …q3s_jd… sent to the joiner's node / sent / also sent to the joiner's person".
- On B's side: "acceptance 6d742f7b… of proposal 69702945… signed by …q3s_jd…" and "proposal … accepted by its room key".
- Back on A: "answer for group-5YMOD… acted on", then "binding: claim + challenge sent to …q3s_jd…".
- **"widening 778c1db1… of …q3s_jd… in group-5YMOD… put (cites acceptance 6d742f7b… of proposal 69702945…)"**.
- "binding opened: …q3s_jd… is …ypIAY0…".

Nothing on A refused anything. The widening was signed and put, but it never concluded: A's roster stayed at one member for the whole 180 s wait. Before it, A's notes show the leave concluding: "removal a8841669… concluded …: every key held for the room is closed" (the resignation, read by `close_ended`).

### The cause

The widening was counted over a member who had left.

- **What CC requires.** CC 3.1.3.2 (part_3 line 1886): "A resignation is an end that names the head it acts from and is no head itself … A counted widening, removal or roster version names in `refs.also.cites` every resignation its signers hold. From that row on, the resigner is out of the members that are counted."
- **The kernel agrees.** Its fixture `crates/ciris-kernel/tests/fixtures/resignation.json` has two cases: "a resigns; an admission that does not cite it is still counted over a" and "an admission citing a's resignation is counted over b and c".
- **What the server cited.** Its widening named only the acceptance, plus what persist's `seats::counted_cites` returns. That is only the voices' key-list entries (persist `src/ask/seats/counted_cites.rs:44`), never resignations.
- **So, in the chat of two.** The widening seating B's new key was counted over {A, B's key that left}. Under `majority`, A's voice alone is 1 of 2, not a majority, so the widening waited for ever.
- **Why three members passed.** After B left, the room was {A, C, B's old key}. The widening voiced by A and then C is 2 of 3, which is a majority even with the old key counted. That is the only difference between the two stories. Same code path, same `left/{room}` mark on B, same rejoin (B's notes: "rejoining group-5YMOD…: the room key that left is retired; the acceptance mints a new one", then a new key offered and its acceptance signed).

### The merged items, checked

- **#1073 (devices: the proposal sent to the joiner's node, room key and person).** It appears identically in the FIRST seating, which concluded: proposal 7325d9ea…, "sent to the joiner's node / sent / also sent to the joiner's person". B skipped the duplicates ("was already accepted here; this copy is skipped"). Not the cause.
- **"binding flow not acted on: binding.no_challenge_out (409)".** It follows "binding opened" in BOTH seatings, so it is a repeated challenge reply after the binding had already opened. The first seating concluded with it. Not the cause.
- **The block gate (`peer_block::gate_claims` at accept, `src/rooms.rs` accept path).** B's accept answered 200 and signed the acceptance, and A acted on the answer and put the widening. The gate refused nothing on either side. Not the cause.
- **Timing.** Not the cause. The widening was put, and a pending widening concludes on no clock. No wait was changed.

### What changed

- New `RoomsHost::cite_resignations` (`src/rooms/leave.rs`). It adds to a counted row's `refs.also.cites` (persist's `VoiceEntries::Cite`) every concluded resignation of the room this node holds:
  - it reads the membership-stage family, keeps the rows whose `dimension` is `membership:resignation:v1` and whose `group` is the room, and requires `seats::row_concluded`;
  - it is called before the counted widening (`on_answer`) and before the counted removal (`remove`);
  - the proposal (not a counted row) is unchanged.
- Substrate calls used, all already called elsewhere in `rooms.rs`:
  - `rows::rows_by_family`;
  - `seats::row_concluded` (persist `src/ask/seats.rs:4636`);
  - `produce::counted_widening`, whose cites go under `refs.also.cites` (persist `src/ask/produce.rs:952-980`).
- No test changed. The failing test is the proof once it runs.

### Not checked (not built, not run)

- That the door and kernel take a widening citing the resignation in the chat of two and conclude it with A's voice alone. This is the kernel fixture's case, but not on this tree.
- That every member's node holds the cited resignation. If one does not, the widening waits there until it arrives. B signed it, and A holds and carried it.
- A persist ask follows from this and is not filed: every host must do the same. `seats::counted_cites` should name the held resignations as well, and the server's `cite_resignations` would then go. Please forward it to Persist if you agree.
- The scan reads the whole membership-stage family on every counted row. It is fine at room sizes; on a node holding many rooms it is a cost to measure.
