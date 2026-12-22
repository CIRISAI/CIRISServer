# 0.7.7 package "devices": report

Revision 2 (after the lead's rulings on top of 2b669416). What changed since revision 1:

- **#1073:** the 0.7.6 copies are back. The proposal goes to the joiner's node, to its room key and to its person. The rows and binding flows go to the node and to the room key. A repeat is skipped. The mixed-version pairs are in section 9.
- **#991 item 1:** the Constitution answers it. The code is unchanged and already matches; see section 10.
- **#996:** Edge's next-release re-ask is read, and an ask for Edge is written; see section 11.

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
  - **Revision 2:** for a joiner's room key that is not seated, mail now goes to every address in `rcpts_for_key`: first the joiner's node (the node its in-room owner binding names, `bindings.noted_node`), then the room key itself, as 0.7.6 addressed it. That covers the proposal (`on_key_offer`), the rows (`carry_to`) and the binding rows, claim and challenge (`advance_bindings`, `send_flows`). All are sealed to the room key.
  - The proposal copy to the joiner's PERSON is sent again, exactly as 0.7.6 sent it. A comment at the send says it may be dropped in the first release after every field node reads mail addressed to its node key (0.7.7 and later), and why.
  - A seated key is addressed by the key alone, as before.
  - A receiving node adds its own node key to the mailbox recipients (`answer_for`), and opens mail addressed to its node key with its binding key and every room key it holds (`read_mail_locked`).
  - A joiner acts on the first copy of the proposal and skips the others (`on_propose`: one acceptance per proposal; the comment there is updated). Duplicate rows are idempotent. A duplicate binding challenge is answered twice, and the challenger refuses the second confirmation `binding.no_challenge_out` (one note, nothing else). An opened binding is not challenged again (`OpenedBindings::unchallenged` skips `held`).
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
  - Item 1 (a third person not seated): seating is helped by #1073 (mail to an unseated key now routes). The refusal `invitee_has_no_binding_key` to an inviter who is not the unannounced invitee's contact is what the Constitution requires (section 10), so the code is left as it is. What remains open is a product question, not a server defect.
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
  - `rcpts_for_key` (new: the node, then the key, while the key is not seated);
  - node key added in `answer_for`;
  - node-addressed mail opened in `read_mail_locked`;
  - `on_key_offer` sends the proposal to each address and, as 0.7.6 did, to the person, with a comment on when that copy may be dropped;
  - `carry_to`, `send_flows` and `advance_bindings` send to each address;
  - `on_propose` comment updated (up to three copies; the first is acted on).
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
- `a_private_invitation_on_a_second_device_is_proposed_to_its_node` (revised):
  - G2 joins G1 by the code; F invites G to a private room; G2 accepts.
  - F seats G2's key, with all three nodes reading their mail, then 20 s more of reads so the later copies arrive.
  - F's note says "sent to the joiner's node".
  - The repeat test: G2 has exactly one "acceptance … of proposal" note, and F exactly one widening note, however many copies arrived. The test prints how many "this copy is skipped" notes G2 logged.
  - Limit: the test cannot force a second copy to reach G2. It asserts that nothing is done twice, not that a second copy arrived.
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
- Adding the node key to the identity recipients: Edge cuts a node's recipient list at `MAX_RECIPIENTS_PER_FRAME` (64, edge src/mesh/frame.rs:115). A node with about 31 rooms (two ids per room key) was already at that bound, and the node key is one id more. This was not checked further.
- The re-sent key and person copies cost outbox entries and resends until delivered or expired (`INVITE_TTL_S`).

## 8. Questions

1. **#1073 against the Constitution.** CC 3.1.3.2 ("A binding before a seat") says: "So the three flows of a binding also ride a sealed envelope addressed to one room key, outside any content-key wrap." The node-key copy is addressed to a node and sealed to the room key. The room-key copy that is also sent meets the text. Does the node-addressed copy need a reading from the Constitution session? (Edge's own correction asked for it.)
2. **#991 item 1, product.** The Constitution forbids it (section 10). Should the app send a member who is not the invitee's contact through the invitee's contact (that contact invites), or tell them the person must add them first? Today the member gets 409 `membership.invitee_has_no_binding_key`, whose English is not this reason.

## 9. Mixed versions for #1073

- **0.7.7 inviter, joiner on 0.7.6 or earlier.** The inviter sends the proposal to the joiner's node, to its room key and to its person.
  - The node copy is never claimed by the old joiner, so it waits in Edge as `Waiting` and in the outbox until it expires. Nothing is acted on.
  - The room-key copy and the person copy are exactly what 0.7.6 sent, so the old joiner is reached as before: the person copy when its person's mail is handed to it, the key copy once its key is seated.
  - The rows and binding flows also go to the room key, as before, so the challenge reaches the old joiner when its key routes, as on 0.7.6.
  - Nothing the old joiner relied on is gone. The cost is one more outbox entry per send.
- **Inviter on 0.7.6 or earlier, 0.7.7 joiner.** The old inviter sends to the room key and to the person, as before.
  - The 0.7.7 joiner opens person-addressed and key-addressed mail exactly as before: the branches in `read_mail_locked` are unchanged, and only a branch for node-addressed mail was added.
  - It also claims its own node key now. Nothing used to address mail to a node key: the call ringer's `voice_secret` finds no voice for it and ignores it.
  - The only new effect is one more id in the recipient list (see section 7, the 64-id bound).
- **Both on 0.7.7:** the node copy arrives first and is acted on; the key and person copies are repeats and are skipped. The person's other device cannot open the person copy and logs `keys_tried=1` again; that was the complaint in #1073, and it stays until the person copy is dropped.

## 10. #991 item 1 and the Constitution

The text answers the question.

- CC 5.4.6, "What an unannounced identity does without (normative)": "A fedID with no announced node is reached only by handing its node code directly … no forwarder serves a route for it and no stranger can find it." And: "The owner-signed identity occurrence and owner-binding that tie the node to its person ride sealed inside the contact request and inside the acceptance. They are placed addressed to that contact and held by the owner's nodes and the contact alone, inside the audience check."
- CC 5.4.6, "An occurrence follows its bindings (normative)": "A seat in a room places no device there. The co-members of a room hold the occurrences placed at that room, which is how they wrap content keys to them." And: "That is each group the owner re-signed a binding at and each contact a binding was addressed to."
- CC 5.2: "A row is served to a node in its audience and to no other."

**Reading:** an unannounced person's device occurrence, which carries the `room_binding_xwing_pubkey` an invitation is sealed to, is held by that person's nodes and by the contacts it was addressed to. Co-members of a room hold it only once the person's binding is placed at that room. A room member who is not the invitee's contact is outside its audience before the invitee joins. That member's node is refused the rows, so it refuses the invitation `membership.invitee_has_no_binding_key`.

The server already does this (`invite_with` fetches only from the invitee's contact node, owned nodes and linked peers, which serve only within the audience). The code is left as it is. Only the invitee's contact (or, for an announced invitee, anyone) can invite.

## 11. #996 and Edge's next release

What the candidate (edge dae06a6) does:
- In `MeshHandle::request` (src/mesh/node.rs around line 7110), a request with no answer is re-signed for the live link to its target and sent again with the same id, at 3 s, doubling up to 24 s, until its deadline (`fold::ask_again`, src/mesh/node/fold.rs:67–81, `reissue_one(.., true)`).
- At the owner's door a repeat of a pending id is re-proven, and a repeat of an answered one is answered again (`RequestDecision::AnswerAgain`). An id the door never recorded (refused before the door kept it, such as a bad proof) is a new request and is held and shown.

**Covered:**
- An answer lost on a link that is gone at the device's end (#1029's new shape): the re-ask fetches it.
- A join that never reached the owner's door, as long as the device holds a keyed link to the owner: the re-ask delivers it.

**The restart case: not covered by the re-ask alone.**
- After the device restarts, the owner may still hold a link to the device's old process. When the device's new link is attributed, rule 1 of the dialer keeps one link per peer. The restarted-peer exception (`STALE_LINK`, `DialEvent::FarEndLeft`, already in 47.6.3, src/mesh/dialer.rs:30–40) closes the stale link only when frame order proves the far end left: the far end's replication session ran on the old link and the new link was dialled by it, or its session started on the new link.
- A first-run device that has no replication session with the owner gives no such proof. The new link can then lose to the stale one until the transport's own stale close.
- The re-ask sends only on a keyed link to the target (`keyed_link_in`). With no surviving link it counts `mesh_request_reissue_no_link` and sends nothing.

**The busy-until-closed case: not covered.**
- The device restarts while its join is held at the owner's door. The device's new process has a new request id and no record of the old one, so there is nothing to re-ask.
- The owner's door still holds the old request on the stale link: pending and not an orphan. So the new request is refused `mesh_request_key_pending`, answered `Busy` (src/mesh/request.rs:615).
- `Busy` is an answer, so nothing re-asks it, and the server ends the join `add_device.owner_busy`.
- That repeats until the stale link closes (then the old request is an orphan, and a new one replaces it) or the old request's time runs out.

**Ask for Edge (to forward as it stands):**

> CIRISServer#996, the add-device join after the new device restarts (edge 47.6.3, and the candidate dae06a6 with the re-ask).
>
> 1. **Stale link after a restart, with no replication session.** A first-run device (unowned, no replication session with the owner's node) restarts and dials the owner again. The owner still holds a link to the device's old process. `FarEndLeft` needs frame-order proof from a replication session, which this pair never has, so the stale link can survive rule 1 and the device's new link loses until the transport's own stale close. The join request goes out on the new link and is lost, and the re-ask finds no keyed link (`mesh_request_reissue_no_link`). Please give rule 1 a proof that holds for an unowned joiner too. For example: a new link from the same peer key whose handshake is newer than the last frame received on the old link, or a keep-alive on a link that carries only the pairing plane. The newer link should then be kept.
> 2. **A join held on a stale link refuses the restarted device's new join.** The door keeps the old join pending on the stale link (not an orphan, since the link is not known closed), and the new join from the same verified key is answered `Busy` / `mesh_request_key_pending` (src/mesh/request.rs:615) until that link closes. Please treat a pending request whose only links are older than the link the same key just proved a new request on as replaceable (orphan it, withdraw its pairing code with `Gone`, deliver the new one). Alternatively, make the `Busy` for `key_pending` on the join kind a wait the asker repeats, not a final answer.
> 3. For both, a counter the host can read (for example `mesh_dial_stale_link_unproven`, `mesh_request_key_pending_stale`), so a harness run can tell this case from a real busy.
>
> The server side (0.7.7) shows a new join on a link whose earlier join was decided, answers a repeat join of a device it already seated with the same seat, and decides by the link the owner was shown after a move. The harness scenarios `add_device_after_restart` and `add_device_restart_mid_join` in CIRISServer `harness/scenarios_077/devices_scenarios.py` reproduce both cases.

I did not add a server retry for a join answered `Busy`: that would be a server re-ask of the kind I was told not to build.
