# Server 0.6 rev 9: persist 62.0.0 and its folded asks

Branch `feat/0.6-v62-47`. Pins at the end of this rev: ciris-persist `2da3d938`
(release/v62, 62.0.0, kernel `kernel-v0.5.6`), ciris-edge `054c428d` (release/47.0,
which pins the same persist), CIRISVerify v23.8.2. One ciris-persist and one ciris-edge in
the lock.

## 1. Pins

| commit | what |
|---|---|
| `f222b506` | edge `9f824c48` + persist `2da3d938`; the local `[patch]` used while edge re-pinned is gone |
| `877e0ab6` | edge `054c428d` (inline file verbs on persist's `ask::blobs`) |

At edge `593cf62b` the patch resolved but edge did not compile against persist 2da3d938:
`store_port/persist.rs` `may_receive_from` matched `MayReceive` without the new `No` arm
(E0004). Edge 9f824c48 maps it (`audience_not_in_audience`).

## 2. What changed in the server

### 2.1 Owner binding (ask 2)

`auth::ownership::apply_signed_owner_binding` puts the person's key record, then
`Engine::submit_owner_binding`. A `VoiceOutcome::Waiting` is refused with its row id,
reason and the rows it lacks (persist writes them comma-separated in `detail`), logged at
WARN. The scopes are `OWNER_BINDING_INFRA_SCOPES` (`infra:*` only, as persist checks).

The owner is read by `auth::ownership::node_owner`: the kernel's owner reading
(`ask::seats::owner_reading`) over the node's ownership rows (`rows_about_in_family`).
Persist 62.0 retired `Engine::node_owner_binding` (`Unsupported`); every caller moved:
the claim's read-back, the owner gate (`is_steward_bound`), the mesh start (`owned`), the
Python `node_owner` and `start_mesh`.

### 2.2 Room delivery (ask 1)

No server code compensated for `Undecided` (edge asks persist directly through its
store port), so nothing was removed. Measured: in a PUBLIC room persist answers `Yes`
for the member's node and `No` (or `Waiting`) for a stranger's. In a PRIVATE room it
answers `No` for the member's node (section 4, P1).

### 2.3 Inline files (asks 3, 4)

- `RoomsHost::put_file`: the blob (the bytes; in a private room the bytes sealed under
  the writer's current room key) is addressed `sha256:<hex>`; the row is
  `ask::produce::file_row` (`FileAddress::Digest`, `FileBody::Public {format, name}` or
  `FileBody::Private {epoch, minter, sealed}`; no bytes member), signed and put; then
  `Engine::put_file_bytes(row, blob)`. `Stored`/`AlreadyHeld` is success; anything else a
  refusal by name. The server no longer publishes through edge's `Blobs::publish`.
- A blob past `MAX_INLINE_BLOB_BYTES` (1 MiB, CC 2.6.1.3) would be chunked: refused 413
  `files_chunked_not_served` (also for a `stream_id` row on read).
- `RoomsHost::file_bytes`: `ask::blobs::file_row_of` → `ask::blobs::get` on the local
  store; when not held, `Blobs::pull(row, room)` over edge (20 s) and read again; the
  digest is checked here; a private file is opened under the room key (as a client would:
  edge's plain read of a sealed file is `blob_sealed_not_plain`).
- `GET /v1/chat/{room}/files/{row}` answers the bytes (`data_base64`, `sha256`), 410
  `files.withdrawn` for a retracted row.
- `retract` calls `ask::blobs::cut_if_withdrawn` on its target: a withdrawn or recanted
  file's bytes are deleted.

### 2.4 room_binding_xwing_pubkey (ask 5)

`RoomsHost::ensure_device_occurrence(person)` (run on every `read_mail`):

1. a DEVICE key for the person on this node (composite, sealed at rest in the voices
   store, `device/<person>`);
2. its `key:record`: issuer and author the PERSON, `sub` the device key, signed by the
   device key: the shape of the kernel's device-add cases (`persons.*` `rec.k2`).
   Drafted with persist's `emit::key_record_payload` + `emit::draft_row`, because
   `ask::produce::key_record` drafts only a self-issued record (P3). A self-issued
   device record was tried first: the occurrence concluded, but `person_keys` left the
   device out;
3. `ask::produce::occurrence` with `OccurrenceKind::DeviceUnderPerson {["user"]}`,
   `identity_key_id` = the person, `occurrence_key_id` = the device, `device_class`
   `server`, `refs.head` = the person's roster head (`current_roster_heads`, else the
   person's key record), `room_binding_xwing_pubkey` = the device's X-Wing key; signed by
   the person, then the device's `further_voice`.

Measured on its own node: `occurrence_concluded` true, `devices_of(person)` lists the
device with its 1216-byte key. The node's own `publish_bind` route row is untouched, so a
node on a person's machine has both rows.

Removed: `GET /v1/self/room-binding-key` (the per-person stand-in) and every
`binding_key` request member. An invitation is sealed only to the
`room_binding_xwing_pubkey` of each live device of the invitee (`seats::devices_of`);
with none, 409 `membership.invitee_has_no_binding_key`, naming what `devices_of`
answered. New: `GET /v1/self/device-rows` (the person's key record, the device's key
record, both voices of the device occurrence) and an `introduction` member on
`POST /v1/communities/{id}/invites` and `POST /v1/chat` (hex statements, put through the
inviter's door before the read). Only signed rows; the door verifies each. Needed because
a device occurrence of a stranger does not reach the inviter's node on its own.

### 2.5 Invite and decline (ask 7)

The proposal is `ask::produce::propose_member` (head = the roster head, voice = the
inviting voice; `expires_at` 7 days). A decline is `ask::produce::decline_invitation`
(`refs.answers` = the proposal, signed by the person, `RoomVoice::Public`), put on the
invitee's node and carried in the answer envelope; the inviter puts it and notes it.

### 2.6 Feed classes (ask 8)

Nothing in the server: edge's persist adapter reads `ask::reads::feed_item` itself, and
edge 9f824c48 maps persist's six classes. Edge's API takes no class from the host.

### 2.7 Edge 9f824c48 / 054c428d

- One sealed envelope per send (edge `MAX_SEALED_LEN` 48 KiB): the server's splitting
  into `{t: "part"}` envelopes and the inbox's reassembly are removed. A seal past the
  limit is refused 413 `mailbox.envelope_invalid`; `SendOutcome::Invalid` is recorded
  under the same token and logged at WARN.

### 2.8 Verify FFI and tracing (Python module)

- `ciris-verify-ffi` (CIRISVerify v23.8.2) is an optional dep under `python`; a `#[used]`
  static of `ciris_verify_ffi_link_anchor` plus a `black_box` call at module init keep its
  C symbols in `_native.so`. `verify_ffi_path()` is restored in
  `python/ciris_server/__init__.py` as main has it, and is in `__all__`.
- `init_tracing(log_dir=None, filter=None, python_logging=False)` is a pyfunction over
  `install_or_reattach_tracing`, answering `{fresh_subscriber, file_layer_attached,
  first_write_ok, log_path, sink}`. Main's `install_panic_capture` is not in the 0.6 tree
  and is not called.
- Persist 62.0 deleted `ffi::pyo3::register` and its `#[pymodule]`. The server registers
  what persist exports: `Engine` (`PyEngine`) and its exception types. Persist's module
  functions (`reset_engine`, `engine_teardown_wait`, `set_caller_scope`, ...) are private
  at 2da3d938 and are not on the module (P5).

### 2.9 Breaks against the new persist API

| break | fix |
|---|---|
| `federation::trust_root` (constants, `CommittedKey`, `pre_rotation_commitment`, `trusted_roots_of`), `federation::precedence`, `KeyStatementStanding`/`KeyStatementFold`/`fold_key_statement_standing`, `self_roster::vote_envelope`, `reverse_quorum::field` | deleted from persist with no replacement over the earlier rows. `src/gone/retired.rs`: the pure ones copied from d5c98b11; `retired_ids` keeps the producer arm only (the door stamps are gone); `trusted_roots_of` answers `Unsupported` as persist answers every retired read |
| `delegation_scope::ALL` | `/v1/vocabulary` lists the union of `INFRA`, `AGENCY`, `MODERATION` |
| `BlobStorage::list_holders` | `backend::blob_holder_count` answers an error: no holder listing in 62.0 |
| `impl From<FamilyMember> for RosterMember` | the struct literal |
| `Engine::node_owner_binding` (`Unsupported`) | `auth::ownership::node_owner` (2.1) |
| `Engine::delete_traces_for_agent_id_hash`, `Engine::evict_actor` (`Unsupported` in 62.0) | 501 `erasure_not_in_62`, no workaround (`POST /v1/federation/erase-agent-traces`, `POST /v1/auth/erasure`) |
| `identity::edge_signer_from` (a rev 1 `todo!`) | the empty placeholder: edge 47 has no signer type. It panicked every owner-signed HTTP write; rev 9 is the first rev whose claim reached those routes |

### 2.10 Verify version touch points (for v23.9.0)

`Cargo.toml` lines naming `tag = "v23.8.2"`: `ciris-verify-core` (166), `ciris-verify-ffi`
(171), `ciris-crypto` (175, 350), `ciris-keyring` (180, 272, 277); then `cargo update -p
ciris-verify-core` and check the lock holds one of each. `tools/genesis-ceremony/Cargo.toml`
is a separate workspace pinned at v23.8.0 (26, 27). No source names the version.


## 3. Tests

Each test file through the build scheduler (`cargo test --test <name> -- --test-threads=1`),
loopback, homes under /tmp/claude-1000, at edge 054c428d / persist 2da3d938. Type-checks:
`--lib`, `--bin ciris-server`, `--lib --features python` all clean (check only; no wheel
was built).

| test | result | layer |
|---|---|---|
| `claim_v62::a_node_is_claimed_and_owned_on_v62` | PASS (G0 closed: the binding seats, the owner reading names the person) | |
| `self_key_record_v62` | PASS | |
| `setup_first_run` (10) | PASS 10/10 | |
| `mesh_two_node` | PASS (link keyed, routes read in 1.9 s) | |
| `rooms_public_v62::a_public_room_on_one_node` (HTTP) | PASS: past the claim for the first time; files kept by digest and read back, >1 MiB refused `files_chunked_not_served` | |
| `rooms_public_v62::…_below_the_owner_gate` | PASS: `file:v1` row + bytes, read back, withdrawn → bytes cut (`files.bytes_not_held`) | |
| `rooms_v62_rev9::the_device_occurrence_is_live_on_its_own_node` | PASS: `occurrence_concluded` true, `devices_of` lists the device with its 1216-byte key | |
| `rooms_v62_rev9::an_invitation_is_declined_by_a_row` | PASS: sealed to B's device occurrence, B's `membership:decline:v1` held on B and on A, nobody seated | |
| `rooms_v62_rev9::public_room_chat_and_file_reach_the_member_not_a_stranger` | FAIL at step 6. Steps 1-5 pass: B seated, B reads A's chat row, the stranger C holds none and persist answers C `No`; A puts and reads back a 3000-byte file; B holds the `file:v1` row. Step 6: B cannot get the bytes | EDGE (E1) |
| `rooms_v62_rev9::private_room_chat_and_file_reach_the_member_not_a_stranger` | FAIL at step 2: B seated (A's roster holds B's room key) but never receives the chat row (0 chat, 0 key grants) | PERSIST (P1) |
| `rooms_v62_rev9::edge_gap_a_late_joiner_reads_an_earlier_row` | FAIL, as expected (labelled EDGE late joiner). In a private room it is also behind P1, so it does not isolate the edge gap yet | EDGE + PERSIST (P1) |
| `rooms_private_two_node_v62::a_private_room_across_two_nodes` (HTTP) | FAIL at step 4. Steps 0-3 pass over HTTP for the first time (claim, invite sealed to B's device, accept, A seats B's room key through B's acceptance) | PERSIST (P1) |
| `rooms_private_two_node_v62::…_below_the_owner_gate` | FAIL at step 4 (same: B holds 2 widenings, 0 chat, 0 grants) | PERSIST (P1) |
| `calls_two_node_v62::media_across_two_nodes_on_the_call_wire` | PASS: 20 whole 6000-byte frames A→B, `TrackEnded {leave: true}` | |
| `calls_two_node_v62::a_call_across_two_nodes_below_the_owner_gate` | FAIL at step 4: the ring opens on B (`call_ringing`, `by.node: null`); B's own roster view is the founder alone, so B's join is refused `call.not_a_member` | PERSIST (P1/P2) |

Not run: the lib `call_` unit tests, `tests/release_gates.rs` (does not compile at the 0.6
pins, as in rev 8), the localization gate.


## 4. What persist and edge must fix

| # | owner | what | evidence |
|---|---|---|---|
| P1 | persist (or a CC ruling) | `ask::audience::may_receive` answers `No` for a private-room row to the member's node. The room's wrap set holds ROOM KEYS; a node receives a row only when its node key, its owner, or one of its owner's live keys is in the set, and a room key is its own identity (its record is self-issued, the seat commitment hides the person), so it is never one of the owner's keys | on A: `may_receive(chat row, B's node) = Ok(No)`, `wrap_set = [A's room key, B's room key]` (`rooms_v62_rev9` private, step 2). Public room, same flow: `Yes` for B. The room key reaches a node only through an opened binding (CC 2.6.1.11, O1), which persist cannot see. Either persist places room rows through something the host supplies (the binding's node), or the CC links a room key to its person for placement |
| P2 | persist | On the joiner's node the roster does not seat the joiner: B holds both widenings, but `seats::group_view` on B shows the founder alone | `calls_two_node_v62` step 1/4, `rooms_private_two_node_v62` step 4 (`membership:widening:v1: 2`). Likely the rows the widening needs are not delivered to B (P1); to confirm with `ask::admit::lacks` on B |
| P3 | persist | `ask::produce::key_record` drafts only a self-issued record. A device under a person needs `iss` = the person, `sub` = the device key (the kernel's `rec.k2`); with a self-issued record the occurrence concludes but `person_keys` omits the device | `the_device_occurrence_is_live_on_its_own_node`, before and after. The server drafts it with `emit::key_record_payload` + `emit::draft_row`; a `KeyRecord { person: Option<&str> }` would replace that |
| P4 | persist | For a stranger, `may_receive` sometimes answers `Waiting { lacks: [one row] }` instead of `No` (both seen on C for the same kind of row in different runs) | `rooms_v62_rev9` step 3 output |
| P5 | persist | 2da3d938 deleted `ffi::pyo3::register` and the `#[pymodule]`; the module-level functions (`reset_engine`, `engine_teardown_wait`, `engine_teardowns_in_flight`, `set_caller_scope`, ...) are private, so no wheel can expose them | `src/python.rs` `register_persist` |
| P6 | persist | `delete_traces_for_agent_id_hash`, `evict_actor`: `Unsupported` in 62.0 (known; the server refuses `erasure_not_in_62`) | |
| E1 | edge | An inline public file is not pulled to a member node: B's `Blobs::pull(row)` parks and never ends (30 s; also 20 s with the room named), while on A persist answers `may_serve(B's node) = Yes` and holds the blob | `rooms_v62_rev9` public, step 6: `file_row_of = Some(Digest, size 3000)`, `may_serve = Ok(Yes)`, pull `Elapsed`. Edge 47.0 names holders/owed as a wait; the pull likely has no holder to ask |
| E2 | edge | Late joiner: a No for a peer is not asked again on that link | the coordinator's note; the test is in place, behind P1 in a private room |
| E3 | edge | the two call workarounds stay (`EDGE-WORKAROUND(end-call-drops-the-signed-end)`, `EDGE-WORKAROUND(callee-answers-before-join)`); offering-pair calls via `room_member` and `call_room_has_no_key` are later edge pushes | unchanged |


## 5. What is left

- O1, the room-binding handshake for call media (claim → challenge → confirmation,
  `room_binding::OpenedBindings::open_confirmation`): not done in this rev. It is also the
  likely way through P1 (a room key reaches a node through an opened binding).
- The persist v62.0 tag + Verify v23.9.0 + kernel 0.6 re-pin, once with edge (2.10 lists
  the Verify lines). Persist's 9d519b23 producers (`deferral_request`,
  `deferral_response`, `identity_amendment`, `ask::reads::deferrals_of`) are rev 10.
- Legacy modules on `src/gone/retired.rs` (trust roots, precedence, the key statement
  fold) read the earlier attestation rows, which persist 62.0 no longer writes; they are
  inert until ported onto `ask::*` or deleted.
- A wheel build (maturin) and an `nm` check that the `ciris_verify_*` symbols are in
  `_native.so` were not run in this rev.
- Process note: during this rev one `pkill -f` was run by mistake; its pattern could only
  match this session's own waiter shells (it ended the calling shell). No other process
  was touched.

