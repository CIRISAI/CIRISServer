# Server 0.6 rev 7: calls

Tree: `feat/0.6-calls` (off `feat/0.6-v62-47` @ `ca116e3f`). Pins: ciris-edge `593cf62b`
(release/47.0), ciris-persist `d5c98b11`, CIRISVerify v23.8.2.

## 1. What is restored

0.5.255's call code, re-pointed at edge 47's call wire (`WireConfig::call`,
`MeshHandle::call() -> CallWire`). Not redesigned: same routes, same JSON, same ring
behaviour; the plumbing under them is new where edge 47 removed the 0.5 API.

| file | from 0.5.255 | 0.6 rev 7 |
|---|---|---|
| `src/call_frames.rs` | verbatim | the v1 socket layout, its golden vectors (`tests/vectors/call_frames_v1.json`, already on the base) |
| `src/media_render.rs` | verbatim | compiles; no route uses it yet (drive renditions are not ported) |
| `src/call_routes.rs` | routes, JSON, event shapes, tickets, size and video limits | a per-node `Calls` host (`RoomsHost::calls()`) replaces the process globals, so two nodes run in one process |
| `src/call_ring.rs` | ring / end / decline, alert modes, rate, timeout, `answered_elsewhere` | a sealed `RoomBody` envelope instead of edge's opaque request |
| `src/call_wire.rs` | (new) | the bridge from edge's node-addressed call to 0.6's voice-addressed rooms |
| `src/node_control.rs` | 0.5.256 (34c3958f) | `begin_stopping()` / `stopping()`; raised before the read API drains; the ring SSE, the frames socket and the share socket end on it. The lens-core drain budget half has no lens-core on 0.6 |
| `src/qa_call.rs` | not restored | the QA door is not needed by the tests |

`conformance` declares `chat:call` and `chat:call:ring` again.

## 2. Edge 47 API mapping

| 0.5 (edge 45) | 0.6 rev 7 (edge 47) |
|---|---|
| `Edge::join_call_as(room, CallOptions, actor)` | `CallWire::join(JoinSpec { room, call_id, key, roster, attendees, relay, layers })`, then `publish_track(codecs, framing, StreamKind::Media)` |
| `CallOptions.codecs` (video map) | video join: `CodecMap[Av1, H264, Opus]` + `Framing::Fragments`; audio join: `CodecMap[Opus]` + `Framing::None` |
| `Call::publish(frame)` | `CallWire::push_media(stream, MediaFrame { codec, layer, bytes, capture_ms })` |
| `Call::frames()` | `CallWire::next_call_frame()` (the socket encodes `ReceivedFrame` into the v1 `Incoming`) |
| `Call::events()` | `CallWire::next_call_event()`, one reader per node, buffered per call (`EventBox`) |
| `Call::legs()`, `peer_reach` | `CallEvent::Reach { linked }`; reach in views = `MeshHandle::knows_peer` |
| `Call::attendees()` (attendance rows) | attendees are nodes known from the ring answer, `Reach` and `TrackBound`; `set_call_attendees` / `call_roster_changed` when one joins |
| `Call::add_stream` / `end_stream` (share) | `publish_track(.., StreamKind::Share)` / `unpublish_track` |
| `Call::set_relay` | `CallWire::set_call_relay` |
| layers route (filter on arrival) | `subscribe_track(stream, Some(cap))` per stream of that member, kept for later streams |
| `leave_with(SignedEnd)` | `leave_call(backgrounded)`, 500 ms, `end_call()` (see gap C5) |
| `KeyframeWanted` | `CallEvent::KeyframeWanted` → `keyframe_wanted` |
| (none) | `CallEvent::TargetBitrate` → `target_bitrate` |
| `send_opaque_request` (ring kind 3) | `send_sealed(id, voice thumbprint, 45 s, SealedScope::RoomBody, sealed)`; outcome via the mailbox host |
| shaped-only / anonymous refusals | `CallWireError::Refused("call_refused_shaped_only" | ..)` → `call.shaped_only` / `call.anonymous_mode` |

**The server's ports** (`src/call_wire.rs`, set in `mesh_runtime` at mesh start):
- `CallBook`: per room, node ↔ voice, and the nodes of the call's roster. This node is
  seated from its own voice on the room's roster; another node from a ring or an answer
  that opened under this node's voice in that room.
- `BookMembers` (`RoomMembers`): `Member` with the node's key from its own held
  `key:record`; a node not in the book is `Waiting`, never `NotMember`.
- `VoiceKeys` (`CallKeys`): edge names a stream key `(room, minter = publisher node, epoch)`;
  the server maps the node to the voice it writes with and derives with the room-key store
  (`Rooms::stream_dek` over the voice's epoch key). The join names the voice's current epoch
  (`RoomsHost::ensure_key`, minting and granting when it has none).
- `EngineBindingSigner`: the engine's composite key signs stream bindings.
- `MeshStart.call_ports` lets a test hand its own ports.

**The call row**: the opener writes `chat:call:v1` through persist's `content_row`
(`RoomsHost::send_dimension`), sealed in a private room: `{t: "call", call_id: bstr, video,
alert}`. `alert` defaults to `ring` for a room of at most 4 people, else `notify`; an absent or
unknown alert reads `open`. A withdraw of the row means only "stop ringing". End and leave
are not rows.

**The ring** (SUPERSEDED at rev 8, FSD/SERVER_0_6_REV8_MERGE.md: no `from_node`, sealed as
a room wrap under `CEG-room-wrap/2`, nodes only through an opened binding): a CDE map `{v: 1, op: ring|end|decline, room, call_id, from_node, from_voice,
from_kem, video, since_ms, alert | why, joined_by | reason}` sealed with `Rooms::seal_to`
(info `CEG-call-ring/1`, a server choice; Verify has no ruled constant) to the voice's
`kem_xwing_pubkey`, sent as a `RoomBody` to the voice's thumbprint. The receiver opens it
under a voice it holds and drops it unless the sender's voice is on the room's roster as held
there. The callee's answer is an `end {why: answered, joined_by: its node}` to the caller's
voice, sent **before** it joins (the caller seats that node on the roster first; edge brings a
link into the call only when its peer is already on the roster).

## 3. HTTP changes for the client

Routes and shapes are 0.5.255's. Changed or added:

- A call in a PUBLIC room is refused, 409 `call_room_has_no_key`. Rev 8: public-room calls wait on moderation, CIRISConstitution#245 (NOT a private-only rule — CC 5.1 allows a public live stream).
- Member ids: in a private room `member` / `person` are **voices** (room keys), as in the
  rev 6 room JSON. Events also carry `node` (the device). `by` in `call_ringing` /
  `call_notice` is `{member: voice, node, person: null}`.
- Join answer: new `call_row` (hex row id or null); `epoch`, `service_tier` are null;
  `frame_budget_bytes` is edge's `MAX_FRAME_BYTES` (1 MiB) on a video join and null on an
  audio-only one; `relay` is `{relaying: null, relaying_for: 0, relaying_for_nodes: 0,
  serve_seat: false}` (edge 47 has no relay status read); `legs` are linked nodes.
- `state.state` is `live`, `degraded {reason: <edge wait token>}` while the start waits for
  the store, or `ended`.
- `GET …/call`: `recent_attendees` are the openers of call rows from the last 60 s; new
  `calls` (`{row, call_id, video, alert, opened_by, at_ms, withdrawn}`).
- New socket events: `call_waiting {cause}`, `call_started`, `target_bitrate {bps}`.
  `media_path_failed`, `media_path_restored`, `relay_status`, `tier_changed`, `keep_refused`,
  `video_unavailable`, `stream_replaced` are no longer sent (no edge 47 source).
  `stream_ended.ended` is `left` or `ended`.
- `ringing` / `notified` members: `state` is `ringing` or `unreachable` (envelope outcome);
  `in_call` and `refused` are no longer known to the caller (no reply to a ring).
- Layers: `applied: "subscribe_cap"` (edge asks the publisher's side).
- `POST …/call/relay` answers `relaying` as asked.
- Not wired: leaving every call on `enter_background` (0.5 `leave_all_blocking`).

## 4. Tests

`tests/calls_two_node_v62.rs`, two nodes on loopback in process, real sqlite persist stores,
shaping OFF (`MeshConfig.shaping = None`). Run with `--test-threads=1`.

| test | result |
|---|---|
| `media_across_two_nodes_on_the_call_wire` | **PASS** (about 45 s). Both nodes join one call through edge's `CallWire` on the real link, membership and stream keys from the test's ports. A publishes a video track (AV1/H.264/Opus, fragments); B receives 20 whole 6000-byte frames; A leaves; B sees `TrackEnded { leave: true, truncated: false }` |
| `a_call_across_two_nodes_below_the_owner_gate` | **FAIL at step 3**, on a persist gap (C2). Steps 0-2 pass: link; private room, invitation, accepted answer, A's widening; A opens the call (`CallWire::join` Started, the `chat:call:v1` row written and read back with `alert: ring`) |

The offering pair (shaping on) was not run.

## 5. Gaps

| # | owner | call | first error line | stops |
|---|---|---|---|---|
| C2 | persist | `ask::seats::group_view` on the invitee | `persist seats::group_view(group-…): waiting on [RowId(5254d566c122)] (not presentable: [])`: B holds the founding statement (carried in the invitation) but not a row it waits on, so B cannot read the room | test 1 step 3: B has no voice it can name in the room, and a ring is opened only for a room B reads from a voice on its roster. Behind it: G2 (B is not seated: A's roster never lists B after the widening) and G3 (`may_receive` is `Undecided` for room rows, so nothing of the room replicates to B, grants included) from rev 6 |
| C1 | CC / persist | (no call) | no row binds a node to a seat: edge's call roster and `RoomMembers` are by node, the room's roster is by voice, and the person behind a voice is on no row | rev 8: RULED (CC 2.6.1.11): the tie is the binding this node opened; the ring-envelope fill is removed (FSD/SERVER_0_6_REV8_MERGE.md) |
| C3 | persist | `PersistStore::may_show_address` | answers `Unavailable` at this pin; by edge's code (`media_keeper` → `media_standing_wait`) the media dial is not made and the call falls back to the unshaped identity link (`mesh_media_fallback_identity`). Read from the code, not measured: test 2 did not print the counters | test 2 most likely rode the identity link, not the media plane |
| C4 | CC / edge | (no call) | a public room has no room key; edge derives stream keys only from a room epoch key | calls refused in public rooms (`call_room_has_no_key`) |
| C5 | edge | `CallWire::end_call` | queues Leave and End to the driver, then clears the control links synchronously, so the signed end never leaves: B saw no event for 30 s | worked around: `leave_call`, 500 ms, `end_call` |
| C6 | edge | `CallWire::call_roster_changed` | updates the roster but does not bring up a link already attributed whose peer was not on the roster | worked around by answering before joining (the caller seats the callee first) |
| C7 | edge | `PersistStore::room_member` / the mail task | `room_member` is `Unavailable`, so the mailbox never announces a room id; a `RoomBody` routes only because the rooms code announces each voice as an identity recipient | the ring routes (not proven end to end: C2 stops first) |
| C8 | Verify / CC | (constant) | rev 8: RULED: the ring is sealed as a room wrap (`CEG-room-wrap/2`, empty aad, no `dek`); `CEG-call-ring/1` is deleted | none |
