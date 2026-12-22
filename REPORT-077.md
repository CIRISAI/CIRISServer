# 0.7.7 package "devices": report

Nothing was compiled or run (RULES.md). Every claim below comes from reading the code.

## 1. Per issue

- **#1080: DONE (the cause is my reading of the code, not proven).**
  - Cause, as I read it: when the link a held join sits on closes, Edge 47.6.3 moves the code and its held request to the asker's live link (`PairingEvent::Moved`). The server then re-keyed its own row to the new link, so a deny by the link the owner was shown failed the server's own lookup ("no code on link N"), not Edge's.
  - The server now remembers moved links (`HostState::moved`, bounded at 64). Confirm and deny follow that record (`current`).
  - Edge is asked first by the link the owner named: `fold::decide` maps it to the request that code was shown for. Only if Edge answers `UnknownLink` is the current link tried.
  - A moved code now replaces a finished row on the new link instead of being dropped (the old `or_insert`).
  - A deny that Edge refuses now marks the row `gone`, so the owner's list stops showing a request nobody can decide. The answer is still 404 `add_device.request_unknown`.
  - Whether `a_second_pending_join_is_refused_by_name` now passes is not verified.
- **#996: PARTLY.**
  - *Retry after a deny, and the client's case:* fixed. In the pump, `codes.entry(link).or_insert_with(..)` kept a finished row (denied, expired, gone, failed, confirmed, awaiting voice, seated), so a new join held by Edge on the same link was never shown. In the client's log the third try expired 120 s later on A, unseen. It now replaces the finished row (`HostState::hold`). Together with the #1029 fix, the retry seats.
  - *Restart before the join:* I found no server state on either node that blocks it. The owner's server never received a request (no `Show`), so this is Edge's: link and request handling after a restart (a stale link on the owner to the old process, the fold).
  - Harness scenarios are written for both cases.
- **#1029: DONE (server part).**
  - `on_join` refused `add_device.join_pending` while `awaiting` held the device, for up to `AWAIT_TTL` (15 minutes). A device key is minted once, so every retry after a lost answer was refused.
  - Now a confirmed second join from the same device, the same sending node and the same person is answered the same seat again. The person's statement is stored in `Awaiting.statement`; nothing new is written.
  - `JOIN_SESSION_TTL` is not involved: it only bounds the owner-session pickup on the new device.
  - Edge's parts: the `bad_proof` refusal (fixed in 47.6.1) and asking again for an unanswered request (its next release, not re-implemented here). The stage that crashes instead of failing is CIRISHarness's.
- **#1073: DONE.**
  - The proposal (`on_key_offer`), the rows (`carry_to`) and the binding flows and challenge (`send_flows`, `advance_bindings`) for a joiner's room key that is not seated are addressed to the joiner's NODE. The node is the one its in-room owner binding names (`bindings.noted_node`), through the new `rcpt_for_key`. They are still sealed to the room key.
  - A seated key is addressed as before.
  - A receiving node now adds its own node key to the mailbox recipients (`answer_for`), and opens mail addressed to its node key with its binding key and every room key it holds (`read_mail_locked`).
  - The proposal copy to the joiner's person is dropped. It was sealed to a room key only the joining device holds, so the person's other device could never open it.
- **#985: DONE (all three symptoms were already fixed before this commit; nothing changed).**
  - Other members' messages not opening: `reach_room` / `reach_mint` forward other voices' mints to the voice's own later keys, and `catch_up_room_keys` runs on each owed pass (src/rooms.rs).
  - Announce answering 409: an already-announced binding is answered before any signer is looked for (src/claim_remote.rs, around lines 1781–1792).
  - A new contact unable to invite the person:
    - `address_contact`, `binding_for` and `occurrence_for` ops (`address_for_own_node` and the methods next to it);
    - `person_pen_here` falling back to `seated_device_pen`;
    - `address_owed_contacts`.
    All three are in src/add_device.rs.
- **#991: PARTLY.**
  - Item 2 (short-code add hangs): already fixed. The person-rows lookup is bounded by its deadline (src/rooms.rs, the comment citing #991, around line 5320). The internal 403 `community.author_signer_unavailable` log line comes from `communities::pen_of(..).ok()` in src/contacts_chat.rs, which I may not change; that path then asks the other node.
  - Item 3 (names): already fixed. The name is resolved through the noted node's owner (src/rooms.rs, around line 2447), and `adopt_person_name` comes via the `rooms` op.
  - Item 1 (a third person not seated): seating is helped by #1073 (mail to an unseated key now routes). An inviter in a room of three who is not the invitee's contact and cannot reach the invitee's node still holds no rows, so it is still refused `invitee_has_no_binding_key`. That needs a ruling (question 2). Not done.
- **#1081: DONE.** The test is written in `tests/add_device_v62.rs`, and `add_device_v62` is added to CI's named list.
- **#963: DONE (the server owes nothing more).** The cause is Edge's, fixed in 47.6.1. The ended-state status read is correct (withdrawn in the issue's comment), and the three log lines are in place (`run_join`, `pump`).

## 2. Files changed

- `src/add_device.rs`:
  - moved-link record: `MOVED_CAP`, `HostState::moved`, `current`, `note_moved`;
  - `hold()` and its use in `pump` `Show`;
  - `Moved` handling: replaces a finished row on the new link, records the move, updates `Awaiting.link`;
  - `confirm` and `deny` follow moved links, with the Edge fallback; `deny` marks the row `gone` when Edge refuses;
  - `Awaiting.statement` and the re-answer in `on_join`;
  - two unit tests;
  - import `PairingError`.
- `src/rooms.rs`:
  - `rcpt_for_key` (new);
  - node key added in `answer_for`;
  - node-addressed mail opened in `read_mail_locked`;
  - `on_key_offer`, `carry_to`, `send_flows` and `advance_bindings` use `rcpt_for_key`;
  - the person copy and `claimed_person` removed.
- `tests/add_device_v62.rs`: four tests, header table.
- `tests/public_invite_on_a_second_device.rs`: one test, header (file is `test-anchor` gated).
- `harness/scenarios_077/devices_scenarios.py`: new.
- `.github/workflows/ci.yml`: `--test add_device_v62` added to the named suites.

## 3. Tests written

- Unit, `a_new_join_on_a_link_whose_join_was_decided_is_shown`: every finished state is replaced by a fresh held row; a held row is kept as it was.
- Unit, `a_decision_by_the_link_the_owner_was_shown_finds_a_moved_code`: 3→5→9 resolves to 9; a link with a code is itself; a loop is bounded; the record is capped at `MOVED_CAP`.
- `a_join_denied_while_the_window_was_closed_seats_when_asked_again`: the first join ends `denied` / `add_device.denied`; after the owner opens the window, the second is held, confirmed and seated.
- `a_join_asked_again_after_the_owners_deny_is_shown_and_seats`: after the owner's deny, the next join shows as held and seats.
- `a_join_whose_answer_was_lost_is_answered_its_seat_again`:
  - B cancels, then A confirms; A's row reads `awaiting_voice` and the device is not live.
  - B asks again and A confirms: B ends `seated` (not `join_pending`), and the device is live on A and on B.
- `a_device_added_to_a_person_with_no_rooms_receives_its_mail`:
  - B starts unclaimed and runs `room_mail::spawn(OwnedNode)` before the join.
  - After the join, B's notes say "the owner's pen opened (person)".
  - Node C invites the person with B's device rows; B holds the invitation through its loop alone.
- `a_private_invitation_on_a_second_device_is_proposed_to_its_node`:
  - G2 joins G1 by the code; F invites G to a private room; G2 accepts.
  - F seats G2's key, with all three nodes reading their mail.
  - F's note says "sent to the joiner's node"; no note names "joiner's person".
- Harness, `harness/scenarios_077/devices_scenarios.py`:
  - `add_device_after_restart`: the new device restarts 4 s before the join.
  - `add_device_restart_mid_join`: the request is held, then the new device restarts.
  - `add_device_retry_after_deny`: denied by the closed window.
  - `add_device_retry_after_owner_deny`: denied by the owner.
  - `add_device_deny_after_second_join` (#1080): cancel and re-ask while the first is held; the second answer is recorded; one row stays held; the deny by the shown link answers 200; the row reads denied.

  Each ends with the built-in `add_device` stage (the device must end seated).
- Helpers relied on but not checked: `rooms_support::{node, node_unclaimed, until, call}`, `Node.claimed`, the note texts of `room_mail`, and the harness `Node.stop()/start()` and `stage_add_device`.

## 4. New reason ids, routes, feature words, settings

None. The confirm and deny routes (`POST /v1/self/add-device/{link}/confirm|deny`) keep their paths and ids; they now also accept a link whose code has since moved. The deny route marks the row `gone` when Edge holds nothing (still 404 `add_device.request_unknown`).

## 5. Substrate calls (edge d7e3a1c)

- `PairingError::UnknownLink`: src/mesh/wire/pairing.rs:200/203.
- `MeshHandle::confirm_pairing`: src/mesh/node.rs:7562. `MeshHandle::deny_pairing`: src/mesh/node.rs:7576. Both were already used.
- Behaviour relied on:
  - `fold::decide`: src/mesh/node/fold.rs:414;
  - `PairingEvent::Moved`: src/mesh/node.rs:6573;
  - the one-pending-per-key rule: src/mesh/request.rs:615;
  - `mail_claim` (`node_answers_for`): src/mesh/node.rs:3064;
  - `PairingBook::on_request_delivered`: src/mesh/wire/pairing.rs:316.
- Server-side calls added: `OpenedBindings::noted_node` (src/room_binding.rs:237) and `MeshRuntime::key_id`.

## 6. Edits outside my area

- `.github/workflows/ci.yml`: one word, asked for by #1080 and #1081.
- `src/rooms.rs`: outside the listed files, but #1073's code lives there.

## 7. Not verified

- That a moved code is the #1080 cause.
- That persist accepts B putting a second device `key:record` in the re-answered seat, and that `put_device_voice` accepts a re-signed voice.
- That B's cancel really loses the answer in the #1029 test.
- That C routes the person's mail to B, not A, in the #1081 test (A stays up, as in the existing public-invite test).
- That the node id in the in-room owner binding has the format the mesh `key_id` has.
- That Edge delivers mail for a node's own key once the host lists it among its identity recipients.
- That B's own notes keep "the owner's pen opened" (notes are capped at 64).
- The run time of `add_device_v62` in CI (nine mesh tests, run one at a time).
- Nothing in the harness scenario file was run.

## 8. Questions

1. Dropping the person copy (#1073) means a joiner on 0.7.6 or earlier, which neither claims nor opens mail to its node key, gets no proposal from a 0.7.7 inviter. Accept that, or keep the copy for one release?
2. #991 item 1: should a room member who is not the invitee's contact be able to fetch the invitee's device rows (CC 5.2 / 5.4.6)? That needs a ruling.
3. #996 restart-before-join and an owner whose link to the old process lingers (a re-ask answered busy until it closes): should Edge's fold or orphan handling be raised with Edge?
