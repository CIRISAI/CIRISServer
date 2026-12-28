# Server 0.6 rev 11: the room mail loop, edge 323e7598, the wheel, the gates

Branch `feat/0.6-v62-47`. Pins at the end of this rev: ciris-edge `323e7598`
(release/47.0, gate green), ciris-persist `1829f8bd`, CIRISVerify `v23.9.0`. The lock
holds one of each.

## 1. Commits

| commit | what |
|---|---|
| `6f50748f` | the room mail loop; `for_owned_node*` read the owner through the kernel's owner reading |
| `0e3b643c` | localization guard: 15 stale debt entries cleared; two ids emit the bundle's English |
| `1c8ed9bc` | pin edge release/47.0 `323e7598` (only ciris-edge's source rev moves in the lock; cargo's bindgen itertools re-resolution restored by hand, as at `4b65abe9`) |
| `129bd813` | both call EDGE-WORKAROUNDs removed; edge's call refusals answer flat tokens; chat reads order by signed instant |
| `5021797e` | `tests/release_gates` compiles and runs |
| `fa0b6825` | the Python smoke extended; this file (wheel section pending) |
| (this commit) | the wheel section |

## 2. What changed in the server

### 2.1 The room mail loop (`src/room_mail.rs`)

One background task, started in compose with the mesh (none without a mesh) and stopped
after the read API drains and before the mesh shuts down (`stop_step("room mail loop")`,
inside the bounded drain). It drives what rev 10 advanced only on a route read: the
binding flows (claim, challenge, confirmation), invitation answers (the joiner is
seated), carried rows (`t: "rows"`) and invitations held for the person.

- Woken by arrival: edge's `MailHost::deliver` now notifies the inbox
  (`Inbox::arrived`, a `tokio::sync::Notify`; a delivery while no pass waits leaves a
  permit, so the next wait returns at once). Edge 47 has no mail event on its stream; the
  `MailHost` callback is the arrival event.
- Otherwise a poll: never tighter than 2 s (`MIN_POLL`); doubling to 8 s while a binding
  claim is open here (`MAX_WAITING_POLL`), to 30 s when nothing is (`MAX_IDLE_POLL`);
  back to 2 s on any pass that read mail.
- One pass at a time: `RoomsHost::mail_lock` serializes the loop and a route's
  `read_mail` (two concurrent passes could both challenge one claim and the second
  secret would replace the first).
- The pen: the node owner's, opened by the owner binding
  (`owner_signer_capsule::for_owned_node_in`), never a bearer and never the node key.
  An unclaimed node reads nothing; the refusal is logged once per change and noted
  (`RoomsHost::notes`). The pen is re-opened every 5 minutes.
- Stop: the loop selects on its stop channel around every pass and wait; a pass in
  flight when the stop arrives is dropped. A pass that has not finished in 90 s is
  abandoned and logged; a panicking pass is caught and logged. No tracing span is
  entered anywhere in the loop.
- It is not a fixed-grid loop and takes no `loop_cadence` slot.

Found on the way: `for_owned_node` / `for_owned_node_in` read the owner through
persist's `federation::admission::owner_of`, which answers `Unsupported` at persist 62,
so every caller-less owner pen (the self-room drive, self rewrap, add-device) refused.
They now read `auth::ownership::node_owner` (the kernel's owner reading). That reading
names the owner by the identity reference of their composite key; the door now also
accepts the resolved seed when its composite identity reference is the owner (beside
`signer_holds` and `signer_acts_for`). Without that the loop answered
`NotTheOwner` on a correctly claimed node (first run of the new test).

### 2.2 Calls at edge 323e7598

- `EDGE-WORKAROUND(end-call-drops-the-signed-end)` removed: a leave is `end_call` alone;
  `LEAVE_FLUSH` is gone. `media_across_two_nodes_on_the_call_wire` (also changed to
  `end_call` alone) sees `TrackEnded { leave: true }`.
- `EDGE-WORKAROUND(callee-answers-before-join)` removed: the callee joins first, then
  answers the ring.
- `CallWireError::Refused("call_room_has_no_key")` (edge refuses a start with no epoch
  key, before any link) answers 409 `call_room_has_no_key`, the server's own
  public-room token. Before, every `Refused` that was not `call_refused_shaped_only` read
  as `call.anonymous_mode`.
- A media link refused at open because its peer is not on the call's roster is a
  responder-side counter in edge (`mesh_media_refused_not_on_roster`), not an error the
  host receives. The call view (`join_view`) now carries `media_refused: {reason:
  "mesh_media_refused_not_on_roster", count}` when that counter rose since this call was
  joined, else `null`.

### 2.3 Chat order

`RoomsHost::messages` orders by each message's first row's own signed instant
(`asserted_at`), then its row id; an edit does not move a message. It never used arrival
order before either (it sorted the held rows by the same key); the result is now sorted
explicitly on that key after the edit chains are walked.

### 2.4 Localization

The guard is `tools/check_server_localization.py` (run by `tests/localization_gate.rs`).
It reads the en.json of the INSTALLED `ciris-client` package (`ciris_client.locale_bundle()`),
not a file in this repo: the vendored client tree was deleted in 0.5.189. So en entries
cannot be added from this repo; they ship in a ciris-client release.

Done here:
- the 15 stale `KNOWN_UNLOCALIZED` entries (ids whose emitters 0.6 deleted) are removed;
- `chat.unsupported_content_type` and `call.video_two_people_only` emit the English the
  bundle carries (they diverged, a `server-id-text` error);
- `chat.room_keys_unavailable` and `membership.no_mesh` emit one sentence each (they had
  two, a `server-id-single-valued` error).

Result (client 0.5.244, the pin's floor, in a scratch venv; the user site has 0.5.243):

| mode | result |
|---|---|
| default | PASS: 0 errors, 1 warning (coverage) |
| `--strict` | FAIL: 27 of 270 emitted ids have no en.json entry |
| `cargo test --test localization_gate` | 8 of 9 pass; `localization_bundles_pass_the_guard` fails (it runs `--strict`) |

The tokens named for this rev (`files_chunked_not_served`, `erasure_not_in_62`,
`mailbox.envelope_invalid`, `blob_no_candidate_holder`, `blob_not_held`,
`auth.claim.waits_on_key`, `auth.claim.waits_on_rows`, `auth.claim.held`,
`call_room_has_no_key`, `setup_*`) are not seen by the guard at all: it reads only
dotted ids written as a literal next to their English (or a `format!`) in an emitter
call. The flat ones have no dot; `mailbox.envelope_invalid` is a constant;
`auth.claim.*` are match arms with no text beside them. `membership.join_by_vouch_only`
is on the debt list. So the guard neither passes nor fails them.

The 27 uncovered ids, with proposed plain English for the client bundle (the server's
text where it is a literal):

| id | English |
|---|---|
| `binding.challenge_malformed` | The room binding challenge could not be read. |
| `binding.flows_malformed` | The room binding message could not be read. |
| `call.already_in_a_call` | This device is already in a call in another room. |
| `call.no_room_key` | This device can't key the call yet. |
| `call.room_not_found` | That room isn't on this device. |
| `chat.file_too_large_inline` | That file is too large to send in a room. |
| `chat.message_size` | That message is too long. |
| `chat.room_keys_unavailable` | This node holds no room keys right now. |
| `chat.write_failed` | The message could not be written. |
| `community.malformed` | The request could not be read. |
| `community.private_room` | A private room is joined by invitation only. |
| `community.tier_unknown` | Only community rooms can be founded. |
| `community.undecided` | The room has no roster yet. |
| `files.blob_plane_failed` | File storage is not available on this node. |
| `files.bytes_not_held` | The file's contents are not on this device. |
| `files.bytes_not_kept` | The file's contents could not be kept. |
| `files.empty` | A file needs at least one byte. |
| `files.not_found` | That file isn't in this room. |
| `files.withdrawn` | That file was withdrawn. |
| `membership.acceptance_answers_no_proposal_of_ours` | That acceptance answers no invitation from this device. |
| `membership.acceptance_not_by_joiner` | That acceptance was not signed by the person invited. |
| `membership.answer_carries_no_acceptance` | That answer carries no acceptance. |
| `membership.author_signer_unavailable` | This node cannot sign for you right now. |
| `membership.invitee_has_no_binding_key` | That person has no device that can receive an invitation yet. |
| `membership.invitee_malformed` | That person's identity could not be read. |
| `membership.no_mesh` | No mesh runs on this node, so no message can leave it. |
| `membership.proposal_expired` | That invitation has expired. |

Other languages: missing for all 27, and the guard's `--strict` mode treats a missing
en.json entry as blocking; translation is the `localize-ui` run after a client release
carries the English.

### 2.5 Release gates

`tests/release_gates` compiles. Ported (same question): the 2-of-3 roster reads
`strict_majority(baked_accord_roster().len())` (Verify 23 removed
`accord_quorum_from_family`); the ceremony-bundle gate opens a fresh store and reads the
baked `ceg-genesis-bundle/2` back (`genesis_in_force`: held, seats, at least 3 holders, a
family). Deleted rungs, each a thing 0.6 deleted on purpose
(FSD/SERVER_0_6_REV1_PARKED.md): `trace-flow-ingest`, `trace-plane-liveness`,
`distinct-zeroes`; `both-consents` lost its scorer proof and `localization-reachable` its
mesh_config proof (their other proofs stay).

### 2.6 Python smoke

`tests/python_module_smoke.py` adds: `verify_ffi_path()` names an existing file and
`nm -D --defined-only` on it lists `ciris_verify_*` symbols (counted); `init_tracing` is
called with a temp log dir; the five deferral functions exist, are in `__all__` and have
the agent's parameter names in order; `reset_engine` and `set_caller_scope` are on
`ciris_server` and on `ciris_server.persist`.

## 3. Tests

Each through the build scheduler, loopback, homes under /tmp/claude-1000, at edge
`323e7598` unless noted.

| test | result | layer of a failure |
|---|---|---|
| `room_mail_loop_v62::the_binding_opens_both_ways_with_no_read` (new) | PASS (at `0eeba224`: run 1 FAIL, no owner's pen, `NotTheOwner`, fixed; run 3 PASS: invitation, seating, both bindings in 1.6 s, stop in 0.5 ms; at `323e7598` PASS: bindings in 0.5 s) | SERVER (fixed) |
| `room_mail_loop_v62::the_poll_never_runs_tighter_than_two_seconds_and_backs_off_when_idle` (new) | PASS | |
| `a_loop_has_no_bearer` (4) | PASS (after the door's owner lookup was named `owner_of` again for the source gate) | |
| `loop_cadence_gate` | 3 of 4; `the_registry_and_the_call_sites_name_the_same_loops` FAIL: 8 names in `LOOPS` (equivocation, federation_delivery, mesh_config_effect, replication_reconcile, retention, scope_seal, scorer, trace_plane_watch) have no loop since 0.6 deleted them. Not changed here | SERVER (pre-existing) |
| `localization_gate` (9) | 8 PASS; `localization_bundles_pass_the_guard` FAIL (`--strict`, 27 uncovered ids, §2.4) | CLIENT bundle |
| `calls_two_node_v62::media_across_two_nodes_on_the_call_wire` | PASS: 20 whole 6000-byte frames; `end_call` alone delivers `TrackEnded { leave: true }` | |
| `calls_two_node_v62::a_call_across_two_nodes_below_the_owner_gate` | FAIL step 4; steps 0-3 PASS (bindings both ways, A opens, B hears the ring with `by.node` = A's node). B's own roster view is the founder alone: `call.not_a_member` | EDGE (E4) / PERSIST (P2), as rev 10 |
| `rooms_private_binding_v62` run 1 | steps 0-4 PASS (B reads the early and late rows; A reask `yes 3`); step 5 FAIL (`blob_no_candidate_holder`; B `blob_wire_candidate_scan 5`, `blob_wire_store_unavailable 32`; A `blob_wire_store_unavailable 40`); step 6 PASS; step 7 FAIL: B hears the ring, joins, receives no frame in 60 s, no media link either side | step 5 EDGE (E5); step 7 below |
| `rooms_private_binding_v62` run 2 | steps 0-6 PASS (step 5: B pulled the sealed blob and opened it, 3000 bytes); step 7 FAIL: no frame, no link; counters A `mesh_media_no_standing 120`, B `mesh_media_no_standing 120` | EDGE / PERSIST (media standing, below) |
| `release_gates` | 32 PASS, 7 FAIL, 4 ignored (red by design). FAIL: `gate0_the_unproven_gaps_are_still_gaps` + `gate_erasure_noise_floor` (tests/noise_floor.rs gone; erasure is 501 `erasure_not_in_62`), `gate_signed_row_integrity`, `gate_kex_hybrid_and_occurrence`, `gate_identity_is_derived_never_claimed` (proof files deleted in rev 5, no replacement), `gate_substrate_pins_at_target`, `gate_no_substrate_rev_pin_at_release` (persist and edge on revs). `every_ffi_symbol_survives_into_the_built_cdylib` reads `target/release/libciris_server.so`, which this tree's target dir does not hold: it skips and reports ok | not release-ready, by these gates |
| wheel + Python smoke | PASS (SMOKE OK, §4) | |

Step 7 of `rooms_private_binding_v62` passed in rev 10 at edge `0eeba224` (a 3000-byte
frame over A's media link to B). At `323e7598` both nodes count
`mesh_media_no_standing` (edge's `media_caller_standing`: `may_show_address` and then
`room_member(group, peer node thumbprint)` answer No for the other node), so neither
dials a media link. The room's members are room keys; the nodes are reached through the
in-room owner bindings, which `room_member` on a node key does not appear to follow.
Edge's or persist's to answer; the server change in this step (the callee answers after
it joins) does not touch standing. `mesh_row_unsolicited` was not among B's or A's counters printed at step 7 of run 2 (the filter included it).

## 4. The wheel

Built from `129bd813` (source identical to this commit's for everything the wheel
carries) with `maturin build --release --strip --offline --auditwheel skip -i python3`
(the `[tool.maturin]` features, `extension-module`), through the build scheduler
(987 s, memory peak 7.5 GB).

| | |
|---|---|
| path | `/tmp/claude-1000/ciris06-wheel/ciris_server-0.5.255-cp310-abi3-linux_x86_64.whl` (the older wheel of the same name there, sha256 `f2e2ca76…`, 73 MB, was removed) |
| sha256 | `73376536bd8380797bb6662cfd65f6f15e7248ae73ba5bc2267153816b9a3b85` |
| size | 26,159,583 bytes |
| version | `0.5.255` (the crate version in Cargo.toml; not bumped in this rev) |
| `ciris_verify_*` defined in `_native.abi3.so` (`nm -D --defined-only`) | **89** (`tests/release_gates/ffi_symbols.rs` lists 88 from the 0.5.166 baseline; its built-artifact check reads `target/release/libciris_server.so`, absent here, so it did not compare) |
| Requires-Dist | `ciris-client>=0.5.244,<0.6` only. It does NOT declare `ciris-verify` (persist's Python floor `ciris-verify>=23.9.0,<24` is not in the wheel's metadata; the Verify FFI is folded into `_native`). ciris-verify was not installed |

Smoke: fresh venv in the scratch dir (`python3 -m venv`, `pip install --no-deps`),
`python -I tests/python_module_smoke.py`: **SMOKE OK**. Engine open, task round-trip,
`sign` 64 + 3309 bytes and `verify_hybrid` (own True, tampered False), `node_owner()`
None, mesh verbs raise before `start_mesh`, `verify_ffi_path()` names the installed
`_native.abi3.so` (89 `ciris_verify_*`), `init_tracing(log_dir)` answers
`{fresh_subscriber: True, file_layer_attached: True, first_write_ok: True, sink: file}`,
the deferral signatures:

```
emit_deferral_request(deferral_id, task_id=None, thought_id=None, reason_digest=None, domain_hint=None, room_id=None)
emit_deferral_response(request_id, approved, bearer=None, amendment_digest=None)
emit_identity_amendment(amendment_digest, authorized_by, request_id=None, prev=None)
deferrals_of(agent=None)
deferral_rows(ids)
reset_engine(timeout_seconds=...)
set_caller_scope(label=None)
```

The names and order match the 0.5 pyfunctions the agent calls
(`main:src/lib.rs`); 0.6 makes `task_id`, `thought_id`, `reason_digest` (request) and
`request_id` (amendment) optional, and adds `deferrals_of`, which 0.5 did not have.
The smoke's Engine home is a `tempfile.mkdtemp` under /tmp, as before.

## 5. What is left

- E4, E5 (edge), P2 (persist, with E4), and the media standing for a room peer's node
  (`mesh_media_no_standing`, §3).
- The 27 en.json entries (§2.4) in a ciris-client release, then `localize-ui`; the
  pyproject floor moves with it.
- `loop_cadence::LOOPS` names 8 loops 0.6 deleted.
- The four release-gate rungs whose proofs rev 5 deleted (erasure, signed-row integrity,
  KEX, identity derived) need 0.6 proofs or a deliberate decision to drop them; the
  substrate pins need tags.
- The amendment verdict and profile digest (`KERNEL-PENDING(profile-digest)`), as rev 10.
