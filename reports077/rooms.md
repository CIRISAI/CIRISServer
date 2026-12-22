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

## Round 3: `keys_turned_NOT` in `leave_pair` and `leave_room3` (run `hv26b`)

### Why "before" read null

`_gone` read the writer's epoch (`GET /v1/chat/{room}/messages` → `epoch`, i.e. `RoomsHost::current_epoch`) AFTER the leave. The leave had already concluded on the writer, so its `close_ended` had closed every key held for the room ("every key held for the room is closed; the next write mints"). That makes `current_key` answer none, and the route answers `epoch: null` until the next write mints.

So the null was the keys closing, not a missing read. The check compared the minted epoch with a value that is null by construction, and it could never pass. The member asked (the writer, `others[0]`) and the time were right; the field reads null between a close and the next mint.

### Did the keys really turn? Yes, in both runs (from the node logs)

**`leave_pair`** (alice wrote, bob left):
- alice `22:48:40.037` "minted an epoch key … epoch=1 recipients=1" (bob's key).
- bob `22:48:46.615` "this person left the room (resignation signed)".
- alice `22:48:47.115` "minted an epoch key … epoch=2 **recipients=0**": nobody besides alice, so not bob's key.
- alice `22:48:47.266` "content row admitted … row=0e03a1bf…" (the message after the leave).
- **bob's `node.log` has no admission of row `0e03a1bf…`.** Bob's last admitted row is `0459d967…` at 22:48:46.02, before the leave, and the next line about the room is "rejoining" at 22:48:49.70.

**`leave_room3`** (alice wrote, bob left, carol stayed):
- alice `22:49:02.865` epoch=1 recipients=1.
- bob `22:49:33.651` resignation signed.
- alice `22:49:34.998` "epoch=2 **recipients=1**" (carol's key only).
- Row `26479efc…` admitted on alice (22:49:36.70) and carol (22:49:36.73), and **not on bob**. Bob's next room line is "rejoining" at 22:49:40.72.

One thing to know, not a defect of the leave: after bob rejoined under a new key, alice logged "granting a mint to keys it has not reached … epoch=2" and "… epoch=1" at 22:48:50 (`leave_pair`). So a person who comes back is granted the room's earlier epochs, including the one written while they were away. That is the existing joiner rule (`reach_room` grants every mint to a key that has not had it). Whether a returning member should read what was said while they were gone is a policy question for the owner. The leave code does not decide it.

### What changed in the harness (`harness/scenarios_077/rooms_scenarios.py`)

- Each leave stage reads the writer's epoch BEFORE the leave (`_epoch_before`) and passes it to `_gone`:
  - `leave_room3`, `leave_pair`, `leave_device` (the peer), `leave_call`;
  - `leave_others_offline` (read before the other node is stopped);
  - `leave_cut_off` (read before the cut).
- `keys_turned` now asserts that the epoch after the first write following the leave is new: greater than the one before the leave, or any minted epoch when the writer had never written. It records the null read between the close and the mint as `epoch_after_leave_before_write`.
- New step `leaver_never_takes_it`, the "cannot open it" half. It takes the message's `attestation_id` from the send's answer and asserts, about 10 s later, that the leaver's `node.log` has no "content row admitted … row=<id>". The leaver's route answers `community.left` whatever it holds, so the node's own admission log is the evidence. In both runs above the row never reached the leaver.

### The other leave scenarios (`summary.txt`, all ten in)

- **PASS:** `leave`, `leave_self_room`, `leave_decline`, `leave_seating`.
- **`leave_others_offline`, `leave_cut_off`: `keys_turned_NOT` only, the same false check.** The keys did turn (node logs):
  - `leave_others_offline`: bob signs the resignation at 23:00:36.48; alice mints "epoch=2 **recipients=0**" at 23:00:39.89 (alice's epoch 1 had recipients=1).
  - `leave_cut_off`: bob signs, cut off, at 23:02:12.96; alice mints "epoch=2 **recipients=0**" at 23:03:04.20, once the links were back.
  - In both, the cut-off and offline parts passed: `cut_leave:not_told_while_cut` read count 2 while cut, `others_see_gone` came after the links returned, and `back` was true with a new key.
- **`leave_call`: `keys_turned_NOT`, a REAL miss.** It read `epoch_before: 1, epoch_after: 1`. Alice read bob gone at +2.1 s and wrote at +2.7 s still under epoch 1, a key bob holds. Alice's node logged no "removal … concluded … every key held for the room is closed" for this resignation. The keys are closed only by the admitted-row hook, which rides the mail pass, and alice's pass (busy with the call) had not run yet. The row was not served to bob (bob is out of the wrap set), but it was sealed under a key bob has, which a leave must not allow.
  - Also: bob signed TWO resignations 1 ms apart ("resignation signed … row=74a325…" and "… row=e1bd4777…" at 23:03:25.486/.487). The mail pass's `finish_leaves` found the leave's mark (it is kept before signing) while the route was still in `leave_here`, ending the call, and signed it too.
- **`leave_device`: three failures.**
  - `keys_turned_NOT`: the same false check. Bob minted "epoch=2 recipients=0" at 22:55:08.45, so neither of the person's devices was granted.
  - `first_device_follows_NOT`, a real miss. The phone's resignation was carried only to bob's key ("carry: 1 rows to …iwgfA…"). Alice's node, the person's first device, never took it in: no row admitted after 22:52:06 and no envelope read after 22:51:47. The resignation ends the whole voice, so after it both devices are out of the wrap set and replication never serves it to the first device. The carry was the only way, and `others` was the roster's other VOICES, which leaves out the person's own other keys.
  - `invited_again_NOT`: bob's re-invitation was sealed to both of the person's binding keys ("sealed to 2 binding key(s)"), and it arrived at, and was held by, the PHONE ("an invitation arrived … by=\"mail\"" at 22:55:08.98), not alice. The mailbox delivers a person's mail to one of their nodes (the harness's known red CIRISServer#982). The harness asked only alice.

### What changed for those

- **`src/rooms/leave.rs`, `resign_owed`.** It reads the person's other keys in the voice from the wrap set BEFORE signing (after the resignation the wrap set leaves the voice out) and carries the resignation to them too. The person's first device then reads the second device's leave and follows.
- **`src/rooms/leave.rs`, new `close_ends_before_write`, called first in `ensure_mint` (`src/rooms.rs`).** Before a write into a private room, when a key left the roster since this host last wrote there (or at the first write since a start), it closes the room's keys for every concluded end held. It uses the existing `close_ended`, once per end, marked. The write then mints a new epoch the leaver is not granted, whether or not the mail pass has run. It keeps the roster at the last write per (home, room) in process memory, so the end scan runs only when a member is gone.
- **`src/rooms/leave.rs`, `finish_leaves`.** It skips a leave less than 30 s old (`FRESH_LEAVE_MS`): the route that made it is still signing. So one leave signs one resignation. `tests/leaving_never_fails.rs` changed to match: the owed resignation is signed by a leave again with the pen, rather than by an immediate `finish_leaves`.
- **Harness `_back`.** It takes the person's other devices (`devices=`) and lets whichever device holds the new invitation accept it, as a person would on the device that shows it. `leave_device` passes the phone.

### Not checked (nothing built or run)

- That carrying to the first device's key (its room key's own record and kem, through `carry_to`) reaches it and that it admits the resignation.
- That `close_ends_before_write` closes in time in `leave_call`. It needs the resignation held when alice writes, which it was: alice read bob gone 0.6 s earlier.
- The cost of `held_ends` on the first write after a start: one scan of the membership family per room.

## Round 4: a joiner gets the current epoch only (CC 4.4.3.16)

### The fault

`reach_room` hands every mint this node holds to `reach_mint`. `reach_mint` grants each mint to every key persist's `key_grants::unreached` lists, whatever the epoch. So a new member, and a person who came back under a new room key, was granted every earlier epoch this node minted. In run hv26b (`leave_pair`), alice granted bob's new key epochs 2 and 1 at 22:48:50.65 and 22:48:51.00.

### The rule, and where it already lives

- **CC 4.4.3.16 (part 4, line 926; `history_on_join`, line 734):** "A new member at those scopes is granted the current epoch's key when a minter's roster gains them … and no earlier epoch's", and "A member's new device at those scopes is granted every epoch that member's other devices already hold".
- **Persist already states it**, in `owed_by` (`ask/owed.rs`, `epoch_grants`, line 837 in the pinned ec5b228; the same in persist-26):
  - "For the minter's CURRENT epoch … every key of the wrap set the mint has not reached is owed; for an EARLIER epoch only an unreached key whose voice already holds it through another key (a member's new device), never a new member".
  - A voice "holds" a mint there when a key of it in the wrap set is not among the unreached.
  - That function is private to `owed_by`. `unreached`, which the server's sweep reads, applies no epoch rule.

### What changed

- **`src/rooms.rs`, new `epoch_recipients`** (the one rule, pure), used by `reach_mint`:
  - never this node's own key;
  - a forward of another voice's mint goes to the holder's own voice's keys only, unchanged;
  - this voice's CURRENT epoch goes to every unreached key;
  - an EARLIER epoch goes only to keys of a voice that already holds it: a key of the voice in the wrap set is not unreached, or is this node's own key, because the minter's voice holds its own mints.
- **"Current"** is the minter's open key (`Rooms::current_key`, edge `src/rooms/keys.rs:1283`). A key closed by a leave or removal (a rotation due) is not current. So after a close, a joiner is granted nothing until the minter's next write mints the new epoch, which goes to every member then.
- **Admission is unchanged.** `grant_current_to` already reaches the current epoch, or mints when there is none: "where a rotation is due, the minter rotates at that instant". A joiner is never left with nothing once the minter has a current epoch.
- **"Was a member then" uses persist's own test:** the voice holds the mint through another key. A person who came back under a new room key is a new voice, holds nothing, and gets the current epoch only. A member's later device is a further key of a voice that holds the mint, and gets it.

### The #949 case, decided

A member seated DURING epoch E whom the minter had not reached:

- **E still current:** they are reached by the sweep. This is #949's real case ("reaches a member whose seat concluded after the mint"), kept.
- **E turned before the reach:** they get the new current epoch, not E. The turn is a rotation for a removal (CC: "Removal rotates the epoch; admission does not"). The rule reads only what the rows show now (which voice holds which mint), not when a seat stood. It is the same answer `owed_by` gives, so the sweep and persist's owed list cannot disagree. The cost: what was sealed under E before they were reached is not theirs.

### A conflict with test (a) as asked, by the Constitution

"B reads what is written after the return and never the message from while B was away" does not hold under CC 4.4.3.16.

- Bob leaves, so alice's epoch 1 closes. Alice writes while bob is away, which mints epoch 2 (wrapped to nobody else).
- When bob comes back, epoch 2 is alice's CURRENT epoch, and CC grants it to him: "content sealed earlier in the epoch the member joins is readable".
- Admission rotates nothing (CC: "Removal rotates the epoch; admission does not"), and no rotation is due at his return, since epoch 2 was never wrapped to a departed device.

So the message from while bob was away is readable to him under the rule. I did not assert either way on it. What the rule forbids, and the tests now check, is the epoch that rotated out at the leave. If the owner wants "nothing from while I was away", that is a rotation at re-admission, which CC 4.4.3.16 would have to say. It is not a server choice.

### Tests

- **Unit, `rooms::leave::tests::an_earlier_epoch_goes_only_to_a_voice_that_holds_it`:**
  - (b) a new member gets no earlier epoch, and the current one goes to every unreached key;
  - (a) one who came back under a new key (a new voice) gets no earlier epoch;
  - (c) a member's later device gets the epochs its voice holds;
  - the minter's own later device gets its mints;
  - a forward goes to the holder's own voice only.
- **Suite, `a_member_of_three_leaves_and_is_invited_back`:**
  - alice writes before bob leaves (an epoch bob holds) and records it;
  - after bob is back, bob reads a message written after the return;
  - alice holds no concluding grant of that pre-leave epoch to bob's new key (persist `concluded_grants_to` on alice's node, by minter and epoch).
  - (c) on the suite level is the existing later-device coverage (`a_second_device_joins`, harness `add_device_later_rooms`, `later_chat`). The rule keeps that case by name, but I added no suite test for it.
- **Harness, `leave_pair` and `leave_room3`, new `_no_earlier_epoch`:**
  - the returner reads a message written after the return;
  - the writer's log, from the moment the re-invitation starts, has no "granting a mint to keys it has not reached room=<room> epoch=<epoch before the leave> … forwarded=false".

### For Persist (please forward)

1. Give the sweep the rule directly. `key_grants::unreached` lists keys with no epoch rule, so every host that sweeps with it must re-apply 4.4.3.16, as the server now does. A read such as `key_grants::owed_keys(community, minter, epoch)`, with the `epoch_grants` filter, would let the server drop `epoch_recipients`.
2. `owed_by`'s "current" is the highest epoch among the grant rows held. After a removal closed the minter's key and before its next write, that is the closed epoch, so `owed_by` would list it as owed to a new member. The server does not act on `EpochGrant` owed items (`add_device.rs`, the `other =>` arm), so nothing is granted wrongly today. The two readings of "current" differ, and a host that does act on them would grant a rotated-out epoch.

### Not checked (nothing built or run)

- That `current_key` answers `None` for a minter whose key was closed by `close_for_removal` (edge filters `!e.closed`, `src/rooms/keys.rs:1288`).
- The suite's 10 s wait for the sweep after the return.

## Round 5: what a mint must cite after a removal

### 1. Our mint, checked against Persist's point

"A new epoch counts as open only if each of its grant rows has every removal of the room in its past" (Kernel `epoch::mint_covers`/`seal_under`, `src/epoch.rs:117-156`; the rows are `seat::room_removals`, `src/seat.rs:14185-14215`).

**What our grant rows have in their past (read from `grant` and persist's `key_grant_signed`, `ask/produce.rs:2175`):**
- `refs.head`, the room's roster head (`self.head`);
- `refs.also.voice`, the minter's voice head;
- `refs.also.cites`, which holds the recipient voice's key-roster heads (`WrapTo.roster_heads`), plus the signer's own key-roster heads, plus the entitling grant on a forward.

Nothing else. Against the three cases:
- **A counted removal: covered.** It is a roster version, so it is the head we name or in its past.
- **A resignation: NOT covered.** "A resignation is an end that names the head it acts from and is no head itself" (CC 3.1.3.2). Until a later counted row cites it, the roster head does not have it in its past, so a mint made after a leave, such as the round-3 mint right before a write, does not cover it. A counted widening or removal made after the leave cites it (Persist's `counted_cites` now names resignations), but a pair or room where nobody is added or removed after a leave never gets such a row.
- **A device evicted from a member who stays: NOT covered** for any grant except, perhaps, grants TO that member's voice, whose cited key-roster heads may have the eviction in their past. Worse, nothing rotated for it at all. The end-of-seat hooks (`close_ended`, `close_ends_before_write`) act on membership removals and resignations only, so a member's removed device kept holding the writer's current epoch.

**Where `room_removals` exists:**

| Persist tree | `seats::room_removals` | `rows::past` | `grantable` / `mint_is_open` |
|---|---|---|---|
| the pinned 63.3.0 (`ec5b228`, `Cargo.lock`) | `src/ask/seats.rs:4136` | `src/ask/rows.rs:1899` | no |
| `persist-26` | `:4136` | yes | no |
| `persist-634` (ca76e4d0) | `:4093` | yes | no |

The fix builds on what we have.

### 2. What a member sees today if a removal is not covered

**Nothing is lost today.** Persist 63.3.0 reads no mint's coverage: no caller of the Kernel's `seal_under` or `mint_covers` exists in it, and a grant's reading (`key_grants::reading_with`) does not ask. Every grant row concludes as before and every member installs its key. Only the bookkeeping is wrong, and it becomes a loss on adoption:

- **Once the server builds on a Persist that reads coverage (`grantable`/`mint_is_open`)**, an uncovered mint reads closed and "nobody new is owed it". A member admitted while that mint is our current epoch would not be granted it, while our writer kept sealing under it. That member would read nothing from us until our next rotation.
- **The evicted device was a confidentiality gap today, not bookkeeping.** A device removed from a member who stays still held the writer's current epoch, and every later message was sealed under a key it holds. It is not served the rows while out of the wrap set, but the key covers them.

### What changed (`src/rooms.rs`, `src/rooms/leave.rs`)

- **`grant` cites the uncovered removals in every grant row**, its own mints and a holder's forwards alike, since every grant row of a mint counts.
  - The rows are `seats::room_removals` less those already in the past of the roster head the grant names (`rows::past`), via the new `removals_to_cite`.
  - They go under `refs.also.cites` through persist's `GrantTo.roster`, as `forward_grant` adds its entitling grant.
  - A read that fails cites none (logged), and the grant is otherwise as before.
- **`ensure_mint` first calls the new `rotate_for_uncovered_removals`.**
  - It reads `room_removals` and compares it with the removals this node's last mint covered (kept as `mint_covers/{room}` in the sealed store).
  - Any not covered closes the keys (`note_removal` → edge `require_fresh_epoch`), so this write mints, and the mint's grants cite it.
  - This is the Kernel's writer duty ("it mints first"). It now also turns the epoch for an evicted device of a member who stays.
  - On the first write after an upgrade, a room with past removals rotates once.
- **`reach_mint` is marked for Persist's `grantable`** ("TO BE REPLACED by one call …"): `unreached`, `is_current`, the wrap read and `epoch_recipients` go; a forward's own-key and own-voice filters stay. `rotate_for_uncovered_removals` is marked for `mint_is_open`.

### Not checked (nothing built or run)

- That the door takes a `key_grant:epoch:v1` whose `refs.also.cites` names removal and resignation rows besides the voice's key-roster heads. The producer puts whatever `GrantTo.roster` holds there, but I did not find a check on what those cites may be.
- The cost: `room_removals` is a fold of the room, now read before every sealed write, and `rows::past` of the head is read at each grant batch. Cites grow with a room's removals not in the head's past.
- That `room_removals` lists an evicted device's row on THIS tree the way the Kernel says (`room_removals` reads each seated key's self or voice roster). No test reaches a device eviction in a room yet.
