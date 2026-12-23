# 0.7.7 package "invites": report

Connect requests that outlive their caller and can be followed from either side's log. Nothing here was compiled or run
(RULES); types and signatures were read at `edge-26` (47.6.3) and `persist-26` (63.3.1; `Cargo.toml` pins 63.3.0).
Commit efaf6b17 was taken in the middle of round 2 and is not a state to build. Round 2 is section 9, round 4 section 10.

## 1. What was built

- **The record and the worker** (`src/connect_requests.rs`, new). One record per person in the sealed store
  (`connect/{owner}/{person}`), written before any work. One loop per node works on the open ones: at most two tries ask
  other nodes at once, one try per person at a time. A try is made when rows land (a look at this node's own store only,
  at least 5 s apart, longer when the store is slow), when a node links, on `enter_foreground`, and on a timer 30 s to 10 min
  (the first repeat is a minute later where every node asked had answered: section 9).
  Open requests go on after a restart. With nothing open the loop waits on a notice.
- **The rooms' part** (`src/rooms/connect.rs`, new): the room of two, the search for a key, the invitation, what became of
  it, the receiving side, `unfinished_chat`.
- **The pair first.** `found_with(.., pair)` writes the pair before the first signed row that names the room. A stop at any
  moment leaves no room, or a room the next try takes up.
- **`POST /v1/chat`** starts or joins a request in a task of its own and then only watches it. Without the flag: up to
  25 s in all, the 0.7.6 answers, never a 202. With it: the room at once, or 202 after 20 s.
- **`POST /v1/contacts`** runs in a task of its own too, and with the flag starts the request once the contact is
  recorded.
- **"Offered" is no longer read as "here"** (`INVITE-WHY.md`): a search ends when a key of the contact's reads. The add's own
  retries are gone; the worker does that job (section 9).
- **Resending.** A mail node keeps an envelope two hours. After that the same signed proposal is sealed again (at the other
  side it is the same invitation, once, with the time it first came), a new one when it has closed. `delivered` is not sent
  again by itself.
- **One case more than 0.7.6:** both asked, our own room has the lower id, and no invitation into it ever left. Their
  invitation is accepted instead of both waiting for ever.
- **A mail pass no longer stops at one invitation it could not save**; the rest of that mail was lost.

**The pen after the session.** The pen the route opened is kept in memory while the request is open: no key open per try.
After a restart it is opened once through `room_mail::PenSource::OwnedNode`, the room mail loop's own door: the node's live
owner binding authorizes it, and it must speak for the person who asked, or the request waits (`connect.cannot_sign`).
While a request to remove this device is open, a try nobody pressed for signs nothing (`connect.device_on_hold`).

## 2. The contract, where it is not true as written, or needed a choice

1. `rows_not_kept`: persist often gives no reason, because the offered rows never reached it. `reason` is then
   `not_landed_yet`, also where persist waits on rows that are not here; otherwise persist's refusal to read what is here
   (`undecided`, `unreadable_row`, `store_error`, `not_decided`). The member is named `reason`.
2. `held_for_them`: edge says "a forwarder holds it or passed it on" and no more. `delivered`: their node took it. Both
   words are true and both are used.
3. `declined` is real: a decline sends a signed row. It counts only when that row is held here, is signed by the person
   asked and answers our proposal. A decline made with no key open sends nothing; the sender then stays at `delivered`.
4. `waits_on` names serve nodes (the mail forwarders this node was given) and the person's own devices. Other linked nodes
   are asked as before and appear in the log only.
5. A flagged `POST /v1/chat` for a chat both are in: `already_member: true`, `request: null`, no `state`. If they asked
   first: `state: "accepted"` as today, plus `request`. For a person this owner blocked: 409 `connect.blocked`.
6. A flagged `POST /v1/contacts`: `request: null` when the code names a node and no person, or when the sealed store did
   not take the record (the contact stands). A 404 `contacts.unknown_fed_id` starts nothing.
7. The list answers `{requests: [entry], total}` (the envelope was not agreed). `try` and `DELETE` answer the entry.
   `try` takes up a stopped request; accepted and declined ones stay. An envelope a mail node already has is not recalled.
8. `in` entries exist for invitations to a room of two, one per room, and for ignored contact requests. Group invitations
   get the log lines only. An `in` entry ends when the invitation is answered or gone.
9. A refused link: edge tells the host the node only once it has attributed the link. Before that the line has the first
   six characters of its address in the mesh ("the node at ..."). Said once per node and reason in ten minutes.
10. `unfinished_chat`: rooms left by 0.7.6 and earlier are known by their founding name `chat` alone; a room a person
    named "chat" themselves, alone and empty, reads the same.
11. "A drop at every await" needs a real store, so it is in the named suite, not a unit test.

## 3. Files

New: `src/connect_requests.rs`, `src/rooms/connect.rs`, `src/rooms/blocked_answer.rs`, `src/rooms/inviter_proof.rs`, `src/rooms/let_in.rs`, `tests/connect_requests_v077.rs`,
`harness/scenarios_077/connect_scenarios.py`.
Shared, small edits: `src/rooms.rs` (module lines, `Inbox::{settled, has_unread, forwarder_nodes}`, the `connect` field,
`found_with`, the pair in `new_voice_of`, typed answers in `fetch_invitee_rows`, `invite_with` split into
`send_invitation`, `hold_invitation_checked`, hooks in `set_contacts_removed`, `drop_ended_contact` and the answer arm),
`src/rooms/leave.rs` (one visibility), `src/communities.rs` (`start_chat`, `opened`, `unfinished_chat`),
`src/room_binding.rs` (`person_claimed`), `src/contacts_chat.rs` (the add, `router`), `src/peer_block.rs` (two hooks), `src/http_log.rs`, `src/log_dedup.rs`,
`src/field_log.rs`, `src/mesh_runtime.rs` (`fetch_person_answer`, `FetchFailed`), `src/node_lifecycle.rs`
(`watch_phase`), `src/room_mail.rs` (`PenSource::open` is `pub(crate)`), `src/conformance.rs`, `src/lib.rs`,
`src/workload.rs` (test table), `tools/check_server_localization.py`, `python/ciris_server/routes.tsv` (by hand, not
generated), `.github/workflows/ci.yml`, `scripts/preflight.sh`, `FSD/MEMBERSHIP_INVITES.md` section 9.
`RoomsHost::contact_ends`, `src/owner_binding_ends.rs` and `contacts_scenarios.py` are untouched.

## 4. Routes, feature word, reason ids

`GET /v1/contacts/connect-requests[?key_id=]`, `POST /v1/contacts/connect-requests/{request_id}/try`,
`DELETE /v1/contacts/connect-requests/{request_id}`: the owner's session only (403 `connect.owner_only`).
Feature: `contacts:connect-request`. No settings.

| id | sentence |
|---|---|
| `connect.looking` | Looking for this person's devices. |
| `connect.nobody_to_ask` | This device isn't connected to anyone who could help find this person. It tries again by itself. |
| `connect.key_not_found` | This person's devices haven't been found yet. This device keeps looking. |
| `connect.rows_not_kept` | This person was found, but their details haven't reached this device yet. It keeps trying. |
| `connect.no_answer` | Nobody who could help find this person has answered yet. This device tries again by itself. |
| `connect.not_connected` | This device isn't connected right now. The request goes out when it is. |
| `connect.no_route_yet` | There is no way to reach this person's device yet. This device keeps trying. |
| `connect.busy_there` | The other side is busy. This device tries again in a minute. |
| `connect.device_not_ready` | This device couldn't do its part yet. It tries again by itself. |
| `connect.cannot_sign` | This device can't sign for you right now. The request goes on when it can. |
| `connect.device_on_hold` | One of your devices asked to remove this one, so it sends nothing by itself until you answer that. |
| `connect.cancelled` | You cancelled this request. |
| `connect.contact_removed` | You removed this person from your contacts, so the request stopped. |
| `connect.blocked` | You blocked this person, so the request stopped. |
| `connect.id_unreadable` | This person's ID can't be read, so the request can't be sent. |
| `connect.in_blocked` | You blocked this person, so their request isn't shown. |
| `connect.in_ignored` | You ignored this person's contact request, so it isn't shown. |
| `connect.in_declined_before` | You said no to this person's invitation before, so it isn't shown again. |
| `connect.in_answered_before` | You already answered this invitation. |
| `connect.in_waits_on_details` | This device is waiting for more details about this person before you can answer. |
| `connect.in_not_readable` | An invitation arrived that this device couldn't read. |
| `connect.in_for_someone_else` | An invitation arrived that was made for someone else. |
| `connect.in_not_saved` | An invitation arrived, but this device couldn't save it. |
| `connect.still_trying` | The invitation hasn't gone out yet. This device keeps trying by itself. |
| `connect.still_preparing` | This chat is still being prepared on this device. Try again in a moment. |
| `connect.not_found` | There is no such request on this device. |
| `connect.owner_only` | Only you can see and change your connection requests. |

`connect.in_*` are `in` entries; `connect.still_trying` is `invitation_refused` without the flag;
`connect.still_preparing` is a 503 without the flag when there is no room in time. All 27 are on `KNOWN_UNLOCALIZED`.

## 5. The log (target `ciris_server::connect_requests`, never collapsed)

- `POST /v1/chat (call ab12cd34): started`, `...: the caller went away before the answer, after 1234 ms; connect request
  ab12cd34 at finding_keys, and it goes on` (every route has the second line; other routes' may be collapsed).
- `connect request ab12cd34 to BobKey: finding_keys, 42 s; <why> (<id>); serve nodes SrvOne, Srv-Tw: rows not kept
  (not_landed_yet); their device BobDev: no route; next try in 30 s`.
- `connect request ab12cd34: rows of BobKey, 10 s after they were offered: offered 7 (1 more were here), landed 0, an invite
  key reads: NO; meanwhile in this node's mesh: mesh_person_rows_offered +7, mesh_want_ids_sent +0, mesh_node_repl_backlog +0,
  mesh_want_timeout_retry +0, mesh_driver_store_unavailable +0, mesh_row_refused +0`.
- `connect request ab12cd34: row 0123456789 (identity:occurrence) is here and does not count yet: waits_on_rows; it names row
  abcdef0123, which is not here` (at most 10, then a count).
- `contact rows ab12cd34 to BobKey: ...`: this person's rows for a contact just added.
- `connect request ab12cd34 from AlicKy: an invitation arrived ...`, then `it is shown ...` or `it is NOT shown: <why>`.
- `a node linked and was refused: node BobDev: mesh_peer_no_route_after_hello`.

## 6. Tests written, none run

- Unit: `connect_requests::tests` (14), `rooms::connect::tests` (3), `rooms::inviter_proof::tests` (2), `communities::opened_tests` (4: no 202 without the flag
  at any stage), `http_log::tests` (2), `log_dedup` (1), `field_log` (1).
- `tests/connect_requests_v077.rs` (13): kept, joined, restarted, cancelled, tried, removed; dropped at every await; a
  half-made room is finished and used; a block stops it; the key arrives late; the rows are offered and land a minute later;
  the add without the flag; the caller goes away; a block there looks delivered here; three nodes at once; somebody blocked
  who says yes is not let in; an older sender's invitation; the claim is proven first. `chat_pair_two_node_v62.rs`: two tests
  now announce both nodes first.
- Harness: `connect_caller_leaves`, `connect_key_late`, `connect_restart_midway`, `connect_blocked`. Only parsed.

## 7. Substrate calls added

Edge: `MeshHandle::fetch_person` node.rs:6726 (typed now), `admitted` :7216, `peers` :7242, `PersonFetch`
person_rows.rs:404, `PERSON_ROWS_REASK_MS` :74, `SendOutcome` mailbox.rs:107, counters person_rows.rs:93,
replicate.rs:163, 261, 336, node.rs:154, driver.rs:48. Persist: `seats::devices_of` seats.rs:4810, `AskError` :252, `group_id32` :233, `rows::rows_by_signer`
rows.rs:2315, `rows_about` :2252, `rows_about_in_family` :2266, `admit::lacks` admit.rs:2112, `verdict::row_state`
verdict.rs:101, `Engine::may_sign_by_itself`.

## 8. Not verified, and not done

- Nothing was compiled: borrow and `Send` errors in the worker's futures are possible.
- That a dropped connection drops the handler at once under the server's HTTP stack (the field log says it does).
- That edge still lists a refused link when its refusal is read; if not, that line is missing.
- `connect_caller_leaves` closes the socket as soon as the request exists; if the answer came first, the "went away" line
  is not asserted.
- An old receiver ignoring `request_id`: read in `hold_invitation` (members are read by name). Not run against 0.7.6.
- A three-node case with a mail node holding the envelope is in the harness only (`rooms_support` cannot name forwarders
  before the mesh starts).
- `openapi.json` does not list these routes, as it does not list `/v1/contacts/requests`.
- Not mine, from `INVITE-WHY.md`: the mesh's date (fixed on another branch), and edge's session that leaves offers unread for
  over 60 s. A request survives that and says so; it does not cure it.

## 9. Round 2

**The remembered room.** `prepare` uses the room remembered for the pair. If this node's in-room owner binding was never
written, it is written first (`complete_pair_room`) and the log says so. `unfinished_chat` is false from the moment the
request is open, before it has come to its room, and after a restart (the kept requests are read first). A half-made room that
no pair remembers (0.7.6 and earlier) names no person, so nothing can tell whose it was: it stays `unfinished_chat`.

**One line per row not held.** Half of it cannot be had here. A row that came and does not count yet has its line: family, 10
hex, persist's token (`verdict::row_state`), and the first row it names that is missing. A row that never came has none: edge
gives the host the number of ids it offered, never the ids, and the door's answer to one stays in edge. It could be had at
edge `mesh/replicate.rs` (about 3856 to 3935, where each `PutOutcome` is read) and, for ids dropped before they were asked
for, at `mesh/person_rows.rs:598` (`OfferBook::take`). The counts in the line above separate those causes meanwhile.

**The owner's bearer.** Any ordinary owner session is enough for the list; only a delegate's session is refused
(`connect.owner_only`).

**The add's retries.** Removed from `contacts_chat.rs`. `send_rows_to` gives the job to the same loop, with or without
`connect_request`: ask until a key READS, send this person's rows sealed, once per add. It survives the call and a restart,
stops on removal and block, and is never in the list (a second record kind, `connect_rows/{owner}/{person}`). While a connect
request to the same person looks for the key, only that one asks. It has no end of its own: for a contact whose key never
comes it asks every 10 minutes. The log lines "asked the linked nodes for the contact's rows" and "went sealed through the
mailbox" are replaced by the `contact rows` lines.

**The minute.** No node is asked about one person twice within 60 s by the worker. A self-answered `offered 0` changes no
node's answer. Two exceptions: a node that has just linked is asked at once unless it had named rows, and the add by ID alone
(12 s, somebody waiting) still repeats to a node that knew nothing, as before.

**A blocked person's yes** (`src/rooms/blocked_answer.rs`). Asked at both steps of a private room: before their room key is
proposed, and before the widening. Person, room key and node are each checked with `gate_claims`; where persist's reading
waits, `refused_here` and the held owner bindings of the refused persons decide, so that somebody nobody blocked does not lose
an answer that is read once. One log line, nothing sent, the kept proposal and invitation dropped, and a mark, so that neither
a second copy nor an unblock seats them.
- **Found while doing it:** after they said yes, their node holds a key for the room and shows no further invitation into it
  (`leave::invitation_held`, "a live seat here": a key held counts as a seat). So their yes is kept here, and a new invitation
  takes it up: they are then let in without pressing again. The rule itself changed in round 4 (section 10).
- An invitation they had not answered while blocked stays good after an unblock.
- No request is kept for group rooms, so a block has none to stop there.

**The claim is proven first** (`src/rooms/inviter_proof.rs`): the invites list and the `in` entries carry `inviter_proven`
(`true`, `false`, `null` while it is not known).

**Not verified:** that a second SQLite writer holding the database for a minute leaves edge's session able to go on (the test
of the offered rows rests on it), and that a blocked person's node can still deliver its answer in the three-node test; if it
cannot, that test fails by saying so.

## 10. Round 4: a yes alone lets nobody in

**The rule** (`src/rooms/let_in.rs`; FSD section 9). In code, "a further key of a person who is in the room" is asked first, else
"does an invitation to them stand"; both need the key proven to be that person's. Asked before their key is proposed and again
before the row that seats it.

**The second device.** A member's later device never sends a yes. It mints its key and the person's first device places it
(`place_device_room_key`, over the add-device channel), so that path does not touch this code at all. The first question is for
two devices of one person that both answered the same invitation. An invitee who answers on their second device FIRST is an
ordinary invitee (`public_invite_on_a_second_device`): their key is proven by the challenge to that device.

**The proof.** Where the node's owner is not known here (an invitation made with rows handed over by hand), the key is proven by
the challenge the room already had. It is sent before the seat now, which costs one more exchange of mail. Releases 0.7.0 and
0.7.6 answer it without a seat (read in their `on_binding`), and are reached at their person's address as the proposal's copy is.

**Another member, or the inviter's other device, reads the yes.** The proposal is placed in the room, and persist's
`may_receive` serves a room row to every key of the room. I read that and did not see it run; the older comment at the widening
says such rows were not replicated. So a joiner from 0.7.7 brings the invitation along, and without it the node waits and seats
nobody.

**"Answered already"** is a mark on the node that let them in, and for every node the person's own rows in the room: an
invitation older than the last time they were let in, left or were removed counts for nothing. An invitation that names the
leave is newer whatever the clocks say.

**The lost yes.** Fixed, small (`leave.rs`): a key that was never seated, with no seat on its way for two hours, no longer hides
a new invitation. Within the two hours it still does.

**Also changed:** the same signed acceptance is acted on once, in public rooms too. A person's rows go to a new key only after an
invitation stands for whom it claims.

**What gets stricter:** a join under way while the inviter's node is updated (its key proposed by the old build, the acceptance
read by the new one) is not seated; the invitation has to be answered again.

**Tests:** `rooms_private_two_node_v62`: `a_removed_member_does_not_come_back_by_an_old_yes`,
`somebody_who_only_knows_the_room_is_not_let_in` (each first waits until the inviter's node has READ the yes). Harness:
`connect_inviter_away`. Unit: `let_in::tests` (1), one case more in `leave::tests`. The second device rests on the existing
`add_device_v62` and `public_invite_on_a_second_device`. None run.
