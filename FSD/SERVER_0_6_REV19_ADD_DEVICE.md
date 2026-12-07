# Server 0.6 rev 19: add a device on edge 47

Branch `feat/0.6-v62-47`, pins unchanged (edge v47.0.0 `ad0b2103`, persist v62.0.2 `54d0c9ab`,
Verify v23.9.0 `5deb3b44`). Rev 18's `setup.add_device_awaits_edge` is gone from the source (it
stays only in the rev 17/18 FSDs, as their record); the 0.5 opaque-introduction port
(`crate::gone::edge` answerer, poll, `/complete`, claim through `setup/root`) is replaced.
Commits: `6f20063e` (wiring, online test), then the tests and ratchet, the two warning fixes and
this file (§7 names the build sha).

## 1. The flow

Edge 47's verbs, as edge's witness `wire_witness_pacer_pairing.rs`
(`node_a_join_shows_one_code_at_both_ends_is_held_and_a_confirm_releases_it`) uses them:

1. **Owner's node (A)** opens "add a device". It answers the person's contact code: a CIRIS-V4
   *user* code (Verify `FedCodeE2::user`) whose one embedded node is A, with A's Reticulum
   transport identity (`MeshRuntime::transport_identity`, X25519 then Ed25519) and, when A listens
   on a specific address, a TCP hint. The same code ungrouped is the QR payload.
2. **New device (B)** reads the code (`FedCodeE2::decode`): the person, A's node key and A's
   destination (Verify `compute_destination_hash` over the route row's name `ciris.federation` /
   `serve`; the test checks it equals A's own destination). B mints (once, sealed) its device key
   for that person (`Voices::device`, the key the rooms already use), drafts the device key's
   `key:record` **issued by the person** (`produce::key_record`, `issuer: Some(person)`) signed by the
   device key, and sends a join: `MeshHandle::request(destination, &node_kid, JOIN_REQUEST_KIND = 2,
   payload)`. The payload (CDE map, under edge's 8 KiB `MAX_OPAQUE_PAYLOAD`): `v`, `person`,
   `record`, `binding` (the device's room-binding X-Wing key, 1216 bytes), `device_class`, `label`.
   Edge binds it to the link's handshake transcript (`join_proof`, signed by B's node key through
   rev 18's `EngineSigner`, verified on A by `RecordVerifier`).
   With `"via": "contact_code"` B first calls `MeshHandle::dial_contact_code(&code)` (a
   `DialError::Waiting` is called again each second, up to 20 s) and sends the join on that link.
3. **Edge holds the join on A.** Both ends emit `PairingEvent::Show` with the same digits and
   words (`pairing_code(link)`); the server takes `pairing_events()` at mesh start
   (`MeshRuntime::take_pairing_events`) and the add-device host pumps them: on A into the list of
   codes on screen, on B into its progress. A code shown on A while "add a device" is closed is
   denied at once (`deny_pairing`): nothing is held for an owner who is not looking.
4. **The owner decides over HTTP.** Confirm keeps the person's pen (owner session, the
   owner-signer capsule) for that link and calls `confirm_pairing(link)`; deny calls
   `deny_pairing(link)`. Only a confirm releases the join to the server's handler.
5. **Seat on A** (`RoomsHost::seat_device`, `src/rooms/device_add.rs`), refused with nothing
   written unless the record decodes as a `key:record` whose `iss` is this person and whose `sub`
   is the key's own reference with user (not node/agent) identity types: put the device's record,
   then the person's voice of the `identity:occurrence` row (`produce::occurrence`,
   `OccurrenceKind::DeviceUnderPerson`, `identity_key_id` = person, `occurrence_key_id` = device,
   `refs.head` = the person's roster head (`current_roster_heads`) or the person's `key:record`
   row, `room_binding_xwing_pubkey` = B's). Answer: the device, the row id, the person's statement,
   and how many person rows B needs.
6. **Second round** on server request kind `SEAT_KIND = 0x0A02` (edge holds only kind 2): B signs
   the device key's own voice over the person's statement (`produce::further_voice`) and sends it;
   A checks it is a voice of that row by that device and from the same verified sender node,
   puts it, and answers `seated` plus the person's rows (`key:record` and the voices of the cited
   heads) that fit; any more are fetched by index. B puts the person's rows, its record, the
   person's statement and its voice, in that order.
7. Both nodes then read the device through persist's seat lane: `seats::devices_of(person)` lists
   it `live` (`RoomsHost::device_seated`).

The server writes no row shape of its own: every row is a persist 62 producer's, signed by the key
it belongs to. No key material crosses: the device key stays on B, the person's pen on A.

Server config changed for this: `RequestDoorConfig::pending_ttl_ms` = edge's `PAIRING_TTL_MS`
(120 s) + 30 s. Edge's default (30 s) would expire the door's pending entry while the join is
still held for the owner, and a confirmed join's answer would never be sent.

## 2. Routes

Owner's node (owner session; a delegated session is refused `add_device.delegated_session` on the
writes):

| route | does |
|---|---|
| `POST /v1/self/add-device` `{seconds?}` | open "add a device" (default 600 s, at most 1800 s); answers `{open, window_secs, code, qr_payload, person, node_key_id, destination}` |
| `GET /v1/self/add-device` | `{open, window_secs_left, requests:[{link, digits, words, shown_secs_ago, state, device_key_id?}]}`; `state` is `held | confirmed | awaiting_voice | seated | denied | expired | gone | failed` |
| `DELETE /v1/self/add-device` | close it |
| `POST /v1/self/add-device/{link}/confirm` | the screens match: `{confirmed, link, digits}` |
| `POST /v1/self/add-device/{link}/deny` | they don't, or no: `{denied, link}` |

New device (loopback only, first run, no session):

| route | does |
|---|---|
| `POST /v1/setup/add-device` `{code, label?, device_class?, via?: "mesh" \| "contact_code"}` | start the join: 202 with the progress |
| `GET /v1/setup/add-device` | progress: `state` (`idle | dialling | waiting_for_owner | seating | seated | denied | expired | failed | cancelled`), `digits`, `words`, `person`, `owner_node`, `device_key_id`, `via`, `link`, `waiting_on`, `seated_at_owner`, and on an end `reason_id`, `error` (English), `detail` |
| `DELETE /v1/setup/add-device` | cancel the join in flight |

Gone with the 0.5 port: `POST /v1/setup/add-device/complete` and the
`/v1/self/device-requests[/open|/{id}/approve|/{id}/deny]` routes. The 0.5 path also claimed B's
node for the person (owner-binding through `setup/root`); this rev seats the device under the
person only (§6).

## 3. Tests

`tests/add_device_v62.rs`, two in-process nodes on loopback TCP (edge v47.0.0's Reticulum layer,
persist 62.0.2 sqlite), each claimed by a person minted on it (`rooms_support::node`); A's person is
the one B joins. All calls go through the routes above with A's owner session.

| test | result |
|---|---|
| `online_join_shows_one_code_and_a_confirm_seats_the_device`: one code (digits and words) on both screens; no row about the device key on A while held; confirm → B `seated`, `seated_at_owner: true`; `devices_of(person)` lists the device live on A and on B; A lists the code `seated` with the device key | **pass** |
| `a_deny_writes_nothing`: deny → B `denied`, `reason_id add_device.denied` with English, edge detail `mesh_pairing_denied`; zero `key:record` / `identity:occurrence` rows about the device key on A and on B; a confirm after it → 409 `add_device.not_waiting` | **pass** |
| `the_contact_code_path`: `via: contact_code` → `dial_contact_code` answers `Waiting(mesh_code_dial_waiting_hints)` every time for 20 s → B `failed`, `add_device.contact_dial_waiting`, detail `mesh_code_dial_waiting_hints`; nothing reached A | **pass (the named wait; the path does not complete, see §6)** |
| `a_second_pending_join_is_refused_by_name`: a second `POST` while one is held → 409 `add_device.join_in_flight`; a second kind-2 request on the wire from the same node key while the first is held → A's door refuses it `mesh_request_key_pending` (the asker, attributed, is answered `Busy`); the owner still sees one held join; deny of the first → B `denied` | **pass** |

Run: 4 passed, 0 failed (89.8 s). One fix the first runs needed is in the test only: the two
nodes' links are left to settle (both `knows_peer`, then 5 s) before the join. A join sent in the
first seconds went on a link edge then closed as a duplicate (`mesh_dial_duplicate_link`), never
reached A's door, and B waited out its request timeout; edge does not fail a pending request when
its link closes.

Also run on this tree: `cargo test --lib` (§5), `localization_gate` (§4).

## 4. Localization

Every id has its English beside it: route refusals as `refuse(code, "id", "English")` literal
pairs, and every id the progress or an edge answer carries in `add_device::TEXTS`
(`("id", "English")` pairs; `text(id)` serves it, `edge_reason` maps edge's `mesh_pairing_denied`
/ `mesh_pairing_expired`). Four ids the client bundle (0.5.244) already has emit its English
exactly: `add_device.no_transport`, `add_device.request_unknown`, `add_device.unreachable`,
`add_device.unexpected`.

Guard against client 0.5.244 (scratch venv): `server-id-text` 0 findings over 219,
`server-id-single-valued` 0, `server-id-coverage` 107 of 307 uncovered (was 79 of 279 at rev 18).
`localization_gate`: 8 pass, `localization_bundles_pass_the_guard` fails on `--strict` coverage
only, as at rev 18 (owner: client). The ratchet `MAX_UNCOVERED` moves 83 → 111 (+29 new, −1
`setup.add_device_awaits_edge`).

New ids for the client's en.json, with the server's exact English:

| id | English |
|---|---|
| `add_device.join_in_flight` | This device is already asking to join. Wait for that request to finish, or cancel it. |
| `add_device.malformed_code` | That code didn't come through whole. Show the code on your other device again and use the new one. |
| `add_device.code_too_old` | That code is too old for adding a device. Open Add a device on your other device to get a new code. |
| `add_device.not_a_person_code` | That isn't a person's code. Use the code your other device shows under Add a device. |
| `add_device.code_names_no_node` | That code names no device to reach. Use the code your other device shows under Add a device. |
| `add_device.own_node` | That code is this device's own. Use the code your other device shows. |
| `add_device.device_class_unknown` | That kind of device isn't one a person's device can be. |
| `add_device.malformed_body` | The request to add a device is malformed. |
| `add_device.not_waiting` | That join request was already decided. |
| `add_device.owner_pen_unavailable` | This device can't sign for you right now, so it can't add the device. |
| `add_device.delegated_session` | Only you can add a device to your identity; a delegated session can't. |
| `add_device.not_confirmed_here` | This device did not confirm that join. |
| `add_device.not_this_person` | That device asked to join a different person. |
| `add_device.join_pending` | That device already has a join waiting to finish. |
| `add_device.not_awaiting` | No join from that device is waiting to finish here. |
| `add_device.record_malformed` | The new device's key record couldn't be read. |
| `add_device.record_not_issued_by_the_person` | The new device's key record is not issued by you. |
| `add_device.record_not_a_device_key` | That key can't be a person's device. |
| `add_device.occurrence_refused` | Your device record for the new device could not be made. |
| `add_device.voice_malformed` | The new device's answer couldn't be read. |
| `add_device.voice_not_the_devices` | The new device's answer is not its own. |
| `add_device.seat_failed` | The new device could not be added. |
| `add_device.denied` | Your other device said no: the codes didn't match, or you declined. |
| `add_device.expired` | Nobody confirmed the code in time. Start again on both devices. |
| `add_device.refused` | Your other device refused the request. |
| `add_device.owner_busy` | Your other device is busy. Try again in a minute. |
| `add_device.contact_dial_waiting` | This device couldn't dial the code yet. Keep both devices on the same network and try again. |
| `add_device.contact_dial_refused` | This device couldn't dial that code. |
| `add_device.cancelled` | You cancelled adding this device. |

## 5. Other runs on this tree

| run | result |
|---|---|
| `cargo test --lib` | 367 passed, 0 failed (the two `add_device` unit tests replace 0.5's two) |
| `every_route_answers` (fresh + claimed) | pass (2/2): 185 routes / 211 calls each (rev 18: 187 routes; the six 0.5 add-device paths became four); **0** backstop answers |
| `mesh_request_v62` (the request door's pending ttl changed) | pass (1/1) |
| `add_device_v62` on the final code | pass (4/4) |
| `localization_gate` with client 0.5.244 | 8 pass, 1 fail (`--strict` coverage only, §4) |

## 6. Left, and on whom

- **Edge (persist adapter), persist: the offline / contact-code path does not complete.**
  `MeshHandle::dial_contact_code` asks the store port `record_dial_hints` first; edge v47.0.0's
  `store_port::persist::PersistStore` does not implement it (the trait default answers
  `Unavailable("record_dial_hints")`), so every call is `Waiting(mesh_code_dial_waiting_hints)`.
  Behind it `admit_dialled_hello` and `admit_contact_owner` are the trait defaults too, and
  persist 62.0.2 has no checked admission of a dialled node's hello to back them (rev 18 §4 found
  the same). The server's side is wired and named; the test pins the wait. Needed: edge's adapter
  maps `record_dial_hints` onto persist's dial-hint store (`FederationDirectory::put_dial_hints`,
  which exists) and persist gives the hello admission; then the same test should seat.
- **Edge (no change asked, noted):** a pending request whose link closes is not failed; the asker
  waits out its timeout (§3). B's join reports `add_device.unreachable` after
  `JOIN_TIMEOUT` (140 s) in that case.
- **Server, next:** claiming B's node for the person (0.5's owner-binding through `setup/root`) is
  not part of this rev; the device is seated, the node is not bound. The pairing code B shows is
  taken from the first code its node shows after the join starts (the link is not known before
  `request` dials); a node that is joining and hosting a join at the same instant could show the
  wrong one.
- **Client:** the 29 ids of §4.

## 7. Wheel and binary

Built from `748b8e4e` (the code of this rev; the commit after it adds only this section) through
the build scheduler: the binary `cargo build --release --offline --bin ciris-server` (607 s,
memory peak 5.74 GB), then the wheel `maturin build --release --strip --offline --auditwheel skip
-i python3` (866 s, peak 7.05 GB). Each replaced rev 18's copy at the same path. Checksums are also
in `/tmp/claude-1000/ciris06-wheel/SHA256SUMS.rev19`.

| | path | sha256 | size |
|---|---|---|---|
| release wheel | `/tmp/claude-1000/ciris06-wheel/ciris_server-0.5.255-cp310-abi3-linux_x86_64.whl` | `1583cda17de822d3145e1a0cc0d7e914e3f93dad598eca3f904cb49ea6c75a2f` | 33,312,076 |
| release binary | `/tmp/claude-1000/ciris06-wheel/bin/ciris-server` | `263a2d5ed31d51b4dc051cc14bdfa0f39247f5a100245c9e49f6229c9cde50e2` | 74,191,496 |

Smoke, fresh venv, `pip install --no-deps`, `python -I`: `tests/python_module_smoke.py`
**SMOKE OK** (`smoke_rel_module.txt` beside the wheel: a fresh `--home` answers `/health` in
1.0 s, SIGTERM stops it with every teardown step logged) and
`harness/traces_pairing/smoke_traces.py <home>` **SMOKE OK** (`smoke_rel_traces.txt`). The binary
by hand on a fresh home (`smoke_rel_binary_rev19.txt`): `--version` names persist 62.0.2
(54d0c9ab), edge 47.0.0 (ad0b2103), verify 23.9.0 (5deb3b44); `/health` answers; the log reads
`mesh started (edge 47)`; `GET /v1/setup/add-device` → `{"state":"idle"}`; `GET
/v1/self/add-device` without a session → 401 `auth.owner_gate.missing_bearer`; `POST
/v1/setup/add-device {"code":"CIRIS-V4-AAAA"}` → 400 `add_device.malformed_code` (detail
`fedcode_crc`) with its English; SIGTERM stops it. The version string is still 0.5.255 (no bump).
