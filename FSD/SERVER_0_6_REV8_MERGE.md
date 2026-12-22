# Server 0.6 rev 8: rooms and calls on one branch, the Constitution's call rulings

Branch `feat/0.6-v62-47`. Rev 6b (rooms, chat, files, seating by acceptance row; was
77f46205) and rev 7 (calls; `feat/0.6-calls` at 824ff422) are one tree. Pins: edge
`release/47.0` at 593cf62b (the branch tip on 2026-11-30, so no repin), persist d5c98b11,
Verify v23.8.2.

## 1. What merged

- `git merge origin/feat/0.6-calls`. One conflict: `src/rooms.rs` `Inbox`, which keeps both
  rev 6b's split-envelope `parts` and rev 7's `ring_sink`. Cargo.toml/Cargo.lock, mesh_runtime
  and the FSDs merged cleanly.
- Both sides' features are kept: rev 6b seats a joiner only by a counted widening citing the
  joiner's ACCEPTANCE row (nothing else is cited in its place; no seating by key record), and a
  `file:v1` row is written only once its blob is on edge's Blobs plane. Rev 7 brings the call
  wire, ringing, frames, share and layers.
- Files stay wired to edge's Blobs: every `file:v1` write refuses `files_blob_plane_unavailable`
  (503) until persist's blob plane lands (G4), and starts working then with no server change.
  Small files ride a chat message inline (`{"t":"file"}`, at most 48 KiB).
- `FSD/SERVER_ASKS_OF_PERSIST_62.md` was committed on its own before the merge.

## 2. The rulings applied

**A room key reaches a node only through a binding (CC 2.6.1.11).** `src/room_binding.rs`
walks: the member's room key → the binding THIS node opened for that room key
(`OpenedBindings::open_confirmation`, Verify's `binding_open`: the confirmation names the
person and the seat commitment on the room key's record opens to it) → a LIVE occurrence of
that person whose `room_binding_xwing_pubkey` is the binding key (`seats::devices_of`,
`binding_key_name`) → that occurrence's route row (`list_signed_transport_destinations_for`,
not retired) → its node (`occurrence_key_id`). `RoomsHost::node_of_room_key` is the one call.

- `from_node` is gone from the ring map. Nothing reads a node from a ring: the receiver seats
  the caller's node in the `CallBook` only if the binding resolves; the caller seats the
  answerer's node the same way; `joined_by` names the answering ROOM KEY.
- Media links go only to nodes in the `CallBook`, and the book holds another node only
  through an opened binding. Edge's `RoomMembers` answers `Waiting` for any other node, so a
  room key with no opened binding is rung by ordinary room delivery (the sealed mailbox to
  its thumbprint) and gets no direct media link.
- No device or node is written into any signed row or room-key record.

**The ring seal.** HPKE base mode, X-Wing / HKDF-SHA256 / AES-256-GCM, to the recipient room
key's `kem_xwing_pubkey`, info `CEG-room-wrap/2` (Verify's `ROOM_WRAP_INFO`), empty aad: the
room wrap, with a map that carries no `dek` (a map with `dek` never reads as a ring).
`CEG-call-ring/1` is deleted. Members: `v`, `op` (`ring|end|decline`), `room`, `call_id`,
`from_voice`, `from_kem`; a ring adds `video`, `since_ms`, `alert`; an end adds `why`,
`joined_by?`; a decline adds `reason`, and `live_call?` (fix/call-split, 2026-12-15: a member
already in another call of the room answers a ring `decline {reason: busy, live_call}` naming
that call; a caller that opened the rung call and nobody answered it joins the live call; an
older node reads only the keys it knows and sees a plain busy). A ring authenticates nothing
and is never trusted for identity.

**Public-room calls.** Refused 409 `call_room_has_no_key` (the one token shared with edge):
public-room calls wait on moderation, CIRISConstitution#245.

**Public-room joins.** Open self-join is cut for 1.0: a public room admits only by invitation
(a member vouches: the proposal and the person's acceptance, counted). `POST
/v1/communities/{id}/join` refuses 409 `membership.join_by_vouch_only`, "a member must vouch
for you (invite) to join this room". No self-admit path. The id is on the localization
guard's queue (`KNOWN_UNLOCALIZED`) with its English.

**The read-API drain bound (0.5.256, restored).** `compose::ReadApi::shutdown` waits at most
`DRAIN_BUDGET` (5 s). Past it, it logs at ERROR the requests still inside by name
(`METHOD /path`), cuts their response bodies, and aborts the listener's task, so the port is
free. Each request is tracked by a middleware until its body ends.

**The edge workarounds stay**, marked for deletion when edge names the fixing commit:
`EDGE-WORKAROUND(end-call-drops-the-signed-end)` (`leave_call`, 500 ms, `end_call`) and
`EDGE-WORKAROUND(callee-answers-before-join)`.

## 3. HTTP changes for the client

- The ring map no longer carries `from_node`. `by.node` in `call_ringing` / `call_notice` and
  `node` in `declined` are the node a binding this device opened names, else `null` (null
  today: see O1).
- `call_room_has_no_key` (409): "Calls in public rooms wait on moderation."; detail
  "public-room calls wait on moderation, CIRISConstitution#245".
- `POST /v1/communities/{id}/join`: 409 `membership.join_by_vouch_only` (was
  `membership.open_door_unavailable`).
- A call with a member whose node no opened binding reaches has no media leg to that member:
  `legs`, `in_call.people[].connected` and `reach` say so; it is not a refusal.

## 4. Tests

Binary (`cargo build --bin ciris-server`) and `--features python` (lib) build. Each test under
the guard, `--test-threads=1`, loopback, homes under /tmp/claude-1000.

| test | result |
|---|---|
| `mesh_two_node` | PASS (link keyed and routes read in 2.3 s) |
| `rooms_public_v62::a_public_room_on_one_node_below_the_owner_gate` | PASS: text, reply, reaction, edit, withdraw, recant; the inline `{"t":"file"}` attachment reads back; `file:v1` refused `files_blob_plane_unavailable` at 10 B and 200 KiB |
| `rooms_public_v62::a_public_room_on_one_node` | FAIL at the claim: G0 |
| `rooms_private_two_node_v62::a_private_room_across_two_nodes` | FAIL at the claim: G0 |
| `rooms_private_two_node_v62::…_below_the_owner_gate` | FAIL at step 4: steps 0-3 pass (invitation, acceptance, A seats B's room key by the widening citing B's acceptance); B holds the widening but no `chat:message:v1` or `key_grant:epoch:v1`: G3 |
| `calls_two_node_v62::media_across_two_nodes_on_the_call_wire` | PASS: 20 whole 6000-byte video frames A→B on edge's call wire; B sees `TrackEnded {leave: true}` |
| `calls_two_node_v62::a_call_across_two_nodes_below_the_owner_gate` | FAIL at step 4: steps 0-3 pass. The ring under the new seal opens on B (`call_ringing`, `by.node: null`, as ruled). B cannot join: B's view of the roster is the founder alone (B does not read the widening that seats it): G3. Step 5 now also needs an opened binding (O1) |
| `self_key_record_v62` | PASS |
| lib `call_` unit tests | PASS, 9 (among them: a ring map names no node; a map carrying `dek` is no ring) |

Not run, and not this rev's: `tests/release_gates.rs` does not compile at this pin (imports
persist/Verify items the 0.6 pins no longer have), and `tools/check_server_localization.py`
already fails on this branch (15 stale `KNOWN_UNLOCALIZED` entries from the 0.6 deletions, two
diverged texts). Both are recorded, not fixed here.

## 5. What remains blocked, and on whom

| # | owner | what | stops |
|---|---|---|---|
| G0 | persist | `Engine::submit_owner_binding` answers `Waiting` (empty reason) for the held ownership row | the claim, so every owner-gated HTTP test |
| G3 | persist | `ask::audience::may_receive` is `Undecided` for room rows | private-room delivery to the joiner (chat, key grants, the widening as B reads it), so B is not on its own roster and cannot join the room's call |
| G1 | persist | `produce::occurrence` writes no `room_binding_xwing_pubkey` (v62.1) | step 3 of the binding chain (no occurrence carries a binding key), so no binding can resolve to a node |
| O1 | server | the binding's three flows (claim, challenge, confirmation in `RoomSealed`) are not run yet; `OpenedBindings` has its one entry point (`open_confirmation`) and no caller | no node is reached through a binding, so no direct media link in a real room call |
| G4 | persist / edge | Blobs plane `Unavailable` at this pin | `file:v1` (refused, wired) |
| C5, C6 | edge | `end_call` drops the signed end; a late roster entry does not take a link that arrived first | the two marked workarounds |
| #245 | CC | public-room moderation | public-room calls |
