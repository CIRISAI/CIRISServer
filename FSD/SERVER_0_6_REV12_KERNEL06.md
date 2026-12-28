# Server 0.6 rev 12: kernel 0.6, edge 80bab6d9, the agent probe

Branch `feat/0.6-v62-47`. Rev 11 ended at `c2073cab`.

## 1. Pins

| crate | rev 11 | rev 12 |
|---|---|---|
| ciris-edge | `323e7598` | `80bab6d9613d809246bac3b966dc943ccacc4fcb` (release/47.0 head at the re-pin, gated green) |
| ciris-persist | `1829f8bd` | `ba3b1580114abfc34f34e5980a1a2a3759161707` (v62/candidate) |
| ciris-kernel (through persist only; the server does not pin it) | `kernel-v0.5.6` `0ca74ab0` | `c252875` (`c2528757`, 0.6.0) |
| CIRISVerify (verify-core, verify-ffi, crypto, keyring) | `v23.9.0` | `v23.9.0` (unchanged) |

The lock holds one of each (`ciris-edge`, `ciris-persist`, `ciris-kernel`). `cargo update -p
ciris-persist -p ciris-edge` also moved bindgen's `itertools` 0.10.5 to 0.12.1; restored by
hand, as at `4b65abe9`. The library, the `python` feature and the 14 named test targets
compiled unchanged at the new pins (`ab75a184`).

Persist `v62.0.0` was tagged after this rev started (`e785d0f2`, tree identical to `ba3b1580`
plus the kernel-v0.6.0 tag pin). Not re-pinned here, by instruction: the last re-pin comes
with the edge sha that pins the tag.

## 2. Commits

| commit | what |
|---|---|
| `ab75a184` | the pins |
| `bb8f84f1` | kernel 0.6 admission (private rooms propose the joiner's room key); the withdrawn-file read; key-wait tokens; the Python probe fixes; tests |
| `f504b501` | localization to the client's English; `loop_cadence::LOOPS`; the inviter's user key record; `test-anchor` compiles again |
| `f8d948d1` | a removal still pending under the room's rule is said, not acted on; call-wire counters |
| (this commit) | this file |

## 3. What changed

### 3.1 Kernel 0.6 admission (CC 3.1.3.2, strict)

The kernel's `admission` (seat.rs, `c252875`) seats a key by a widening only when the
acceptance it cites is signed by that key and answers a `membership:proposal:v1` whose `to`
is exactly that key (`pr.to() != [k]` is `AcceptanceMismatch`), the proposal is vouched by a
member, not withdrawn, carries `expires_at`, and the widening's `asserted_at` is before it.
A founder's seat and a node's seat are no widening.

- **Public rooms** were already right: the proposal names the person, the person accepts,
  the inviter widens.
- **Private rooms** were not: the invitation's proposal named the PERSON, the seat is the
  joiner's fresh ROOM KEY, which the inviter cannot know when inviting. First run at the new
  pins: `rooms_v62_rev9` private cases "A never seated B" (widening put, roster unchanged).
  Now (`RoomsHost::answer`, `on_key_offer`, `on_propose`):
  1. the invitation (unchanged) carries a proposal naming the person (a decline still
     answers it);
  2. accepting mints the room key and answers with `keyed: true`: the room key's record,
     its in-room owner binding of this node, the binding claim, the person's record, and
     NO acceptance; the accepted invitation is kept (`accepted/<room>`);
  3. the inviter checks the record is the offered key's own and names this room, then its
     voice proposes THAT key (`propose_member` naming it) and sends `t: "propose"` sealed
     to the key's `kem_xwing_pubkey` (with its own key record and X-Wing key);
  4. the joiner's room key checks the proposal names it, in that room, signed by the
     inviting voice, signs `membership:acceptance:v1` answering it, and answers;
  5. the inviter widens, citing that acceptance.
- The widening refuses `membership.proposal_expired` when the acceptance's own
  `asserted_at` or the widening's is at or past the proposal's `expires_at`, and
  `membership.acceptance_not_by_joiner` when the proposal does not name the accepting key.
- No other server path writes a widening: the family routes' `add_member` answers
  `Unsupported` at persist 62 (nothing is written), and founding is no widening.
- Tests that seat by hand now read the joiner's mail too while waiting (the second round).
- A resignation names no target in persist's `produce::resign` already; no change.

### 3.2 The owner's own user key record where an owner is read

Kernel 0.6 qualifies every owner answer by the owner's `user` registration. Where the
server reads or makes others read an owner:
- the claim already puts the owner's `key:record` on the claimed node before the binding
  (`apply_signed_owner_binding`);
- the in-room owner binding's owner is a room key; its record (identity type `user`) is
  carried in the invitation (`inviter_record`), the key offer (`record`), the second answer
  and the binding `rows` envelopes;
- the joiner's answer carries the person's record (`person_record`), public and private;
- NEW: a public room's invitation now carries the inviter's own person record
  (`inviter_record`), so the invitee's node holds it.
The two-node tests pass with this (§4); no test reads a federation owner of the other node
directly.

### 3.3 Edge 80bab6d9

- Calls and the join gate ask persist's `node_member` (own seat, or `Through` an in-room
  owner binding). The server's own `RoomMembers` port (`call_wire::BookMembers`) answers
  `Member` only for a node this node seated itself or reached through a binding it opened,
  whose binding (`node_of_room_key`) is a concluded in-room owner binding by the room key:
  the same standing as `NodeStanding::Through`, never wider; a node it does not know yet is
  `Waiting`, never `NotMember`.
- The key verifying a publisher's stream binding is now the one the roster passed to
  `call_roster_changed` names. The server's roster (`call_wire::roster`) lists member NODES
  with each node's own composite key, and the server signs its stream bindings with the
  engine's (node's) composite key (`EngineBindingSigner`): the roster key is the signing
  key.
- The mailbox answers membership asks by `room_of_key` + `node_member` (edge's own port);
  nothing for the server to supply.
- Key waits: a statement held on a key is `waits_on_key_covering_record` or
  `waits_on_key_proof` (edge's `held_wait`). The file read answers them as flat tokens
  (`file_wait_token`); a held claim answers `auth.claim.waits_on_key_covering_record` /
  `auth.claim.waits_on_key_proof` (`ownership::held_token_of`, test
  `claim_v62::a_held_claim_names_its_key_wait`).

### 3.4 Other server changes found by the tests

- A withdrawn file's read answers `files.bytes_not_held` again. Persist `ba3b1580` cuts the
  bytes when the withdrawal is admitted, so `cut_if_withdrawn` found nothing and the read
  went to the network (`blob_no_candidate_holder`). The read now checks the author's
  withdrawal itself (the rule of persist's private `ask::blobs::withdrawn`).
- A removal kernel 0.6 does not count yet is said, not acted on: in a two-member private
  room with consensus `majority`, the founder's lone counted removal is PENDING
  (`pending_of`: `Pending { leaf: "removal", voices: [the founder] }`) and the key stays on
  the roster. The server used to close the epoch anyway, so the next epoch was wrapped to
  the still-seated key and B read "after B". `RoomsHost::remove` now answers 409
  `community.quorum_pending` and closes nothing when the key is still on the roster.

### 3.5 The agent probe (Python)

- `emit_deferral_response` with no owner seed location in the process raises
  `PermissionError("deferral.resolver_has_no_key: ...")` (was `RuntimeError`).
- Deferral errors by class: bad input `ValueError` (`deferral.bad_input`,
  `deferral.unknown_request`; also a malformed `agent` to `deferrals_of`, and a row the door
  finds malformed); refusals `PermissionError` (`not_signed_in`, `delegated`,
  `resolver_has_no_key`, `no_identity`, and NEW `deferral.refused` for any other door
  refusal of the signed row); `RuntimeError` only for an outage (persist `Backend`,
  `PoolExhausted`, `Unsupported`, a signer failure, no Engine).
- `_test_claim(home, owner_seed_hex) -> {node, owner, bearer, seed_dir}`
  (`src/test_claim.rs`, `#[cfg(feature = "test-anchor")]`): the node's key record, the
  owner's software key in `<home>/user_seeds` from the given Ed25519 seed, the owner
  binding through the real `POST /v1/setup/root` router, a Root WA session, and
  `node_key::set_user_seed_dir`. `ciris_server._test_anchor` is `False` in a release build
  and `_test_claim` is absent; the smoke asserts both.
- `init_tracing()`: the console sink writes to stderr, never stdout (it was
  `fmt::layer()`, stdout). The binary's console log moves to stderr too.
- `amendment_digest` takes bare lowercase hex like `reason_digest`:
  `deferral_v62::amendment_digest_is_bare_lowercase_hex_like_reason_digest` (Rust:
  `sha256:` / `SHA256:` prefixes, upper case, 62 chars, empty, on the request, the response
  and the amendment) and the smoke (Python: `sha256:` and upper case `ValueError`, `None`
  `TypeError` / `ValueError`).
- `test-anchor` compiles again: six test-anchor doors used persist APIs 62 deleted
  (`genesis::test_anchor_mldsa_seed`, `install_test_ceremony_outputs_json`,
  `CeremonyState::next_items`/`add_partial`, the 0.5 `GenesisBundle` fields,
  `trust_root::trust_root_valid`, `Invocation::canonical_bytes`). They refuse by name
  (`final_genesis.signer_unavailable` with the bundle's English, `accord.test_holder_not_in_06` as an error string) or log that the
  self-check is gone.

### 3.6 Localization

The eleven ids emit the client's English exactly (diagnostics go to the log through
`rooms::said`); `membership.join_by_vouch_only` left `KNOWN_UNLOCALIZED`; new mail-pass
refusals reuse `membership.acceptance_mismatch` (in the bundle). Guard results:

| bundle | default | `--strict` |
|---|---|---|
| CIRISClient working tree (`client/shared/src/desktopMain/resources/localization`, read through a scratch `ciris_client` shim; the en.json that holds the eleven texts) | PASS, 0 errors 0 warnings (272 ids, 150 texts compared) | PASS |
| installed `ciris-client` 0.5.243 (user site; the latest on PyPI is 0.5.244) | FAIL | FAIL |

`cargo test --test localization_gate` reads the installed package: 8 of 9 pass with 0.5.243;
see §4 for the run with the working-tree bundle. A ciris-client release carrying these
English texts is needed before the gate is green without the shim.

### 3.7 Housekeeping

`loop_cadence::LOOPS` drops the 8 names 0.6 deleted (13 -> 5); `loop_cadence_gate` 4/4.

## 4. Tests

Each named target through the build scheduler (`GRACE_SCHED_OWNER=cirisserver`, critical,
`CARGO_BUILD_JOBS=2`), `--test-threads=1`, homes under /tmp/claude-1000, at the rev 12 pins.

| test | result |
|---|---|
| `claim_v62` (2) | PASS |
| `self_key_record_v62` (1) | PASS |
| `setup_first_run` (10) | PASS |
| `mesh_two_node` (1) | PASS |
| `rooms_public_v62` (2) | PASS (below-the-gate case FAILED first: `blob_no_candidate_holder` for a withdrawn file; fixed, §3.4) |
| `rooms_v62_rev9` (6, incl. late joiner public and private) | PASS 6/6 (first run: 3 FAIL, private seating, §3.1; public withdrawn file) |
| `rooms_private_two_node_v62` (2) | FAIL 2/2 at step 5; steps 0-4 PASS (HTTP and below the gate: claim, invite, two-round seating, B reads A's message). Step 5: §5 F1 |
| `rooms_private_binding_v62` x10 | PASS 10/10 (below) |
| `calls_two_node_v62::media_across_two_nodes_on_the_call_wire` | PASS (20 whole 6000-byte frames; `TrackEnded { leave: true }`) |
| `calls_two_node_v62::a_call_across_two_nodes_below_the_owner_gate` | FAIL step 5; steps 0-4 PASS (rev 11 failed at step 4). §5 F2 |
| `room_mail_loop_v62` (2) | PASS |
| `deferral_v62` (2, one new) | PASS |
| `localization_gate` (9) | 8 PASS; `localization_bundles_pass_the_guard` FAIL against installed ciris-client 0.5.243 (§3.6); with the CIRISClient working-tree bundle (`PYTHONPATH` = the scratch shim): 9/9 PASS |
| `loop_cadence_gate` (4) | PASS 4/4 |
| `release_gates` | 32 PASS, 7 FAIL, 4 ignored: the same 7 as rev 11 (§6) |
| Python smoke, release wheel | PASS (SMOKE OK, §7): 89 `ciris_verify_*`; `init_tracing()` child stdout 0 bytes, stderr 5201; no-pen `PermissionError(deferral.resolver_has_no_key)`; digests; `_test_anchor = False`, no `_test_claim` |
| Python smoke, test-anchor wheel (probe end to end) | PASS (SMOKE OK): `_test_claim` claims the open Engine's node for the probe owner; request -> approved response (the owner's session) -> amendment; `deferrals_of` lists one of each; the response's `iss` is the owner |

`rooms_private_binding_v62`, 10 runs, per step (pass/10):

| step | what | pass |
|---|---|---|
| 0 | A-B and A-C linked | 10 |
| 1 | private founding, a row before B | 10 |
| 2 | invite, two-round seating | 10 |
| 3 | bindings resolve both ways | 10 |
| 4 | B reads the early and the late row | 10 |
| 5 | B pulls the sealed blob and opens it (3000 bytes) | 10 |
| 6 | the stranger C holds none and its pull does not complete | 10 |
| 7 | B hears the ring, joins, receives a 3000-byte frame over A's media link | 10 |

Each run 33-37 s. Rev 11's step 5 (`blob_no_candidate_holder`) and step 7
(`mesh_media_no_standing 120` both sides) do not occur at edge `80bab6d9` (edge `fac41d14`:
the caller's standing is the running call's roster; `52ee4e1e`: a parked pull rescans).

## 5. Failures, owners, evidence

**F1. `rooms_private_two_node_v62` step 5 (both cases): the founder alone cannot remove the
only other member.** Room founded `consensus_protocol: "majority"`, roster {A, B}. A's
`counted_removal` of B is put; persist's verbatim answer on A after it:
`pending_of: Ok([Pending { row: RowId(7a557d07edb7), leaf: "removal", voices:
["urn:...ZYas0R..."] }])` (A's room key only), and `group_view` still lists both keys.
Before §3.4's change the server closed the epoch anyway and B opened "after B" under the new
epoch (`B must not open the new epoch: ... inner: Some(... "after B")`). Now the route answers
409 `community.quorum_pending` and the test stops there (its expectation, "A removes B", is
not what kernel 0.6 counts). Owner: KERNEL / Constitution rule (whether a lone moderator or
founder may remove in a two-member majority room; the kernel's seat.rs says "A moderator's
lone removal is never final" and counts it only under the end rule); persist has no
moderator-removal producer (`ask::produce` has `counted_removal` only). SERVER part fixed
(no epoch is closed on a pending removal). Test expectation to settle with the rule.

**F2. `calls_two_node_v62::a_call_across_two_nodes_below_the_owner_gate` step 5: B joins, a
media link is up both ways, B decodes no frame.** Counters at the 60 s timeout:
- A: `mesh_media_link_up 1`, `mesh_advertise_reask_{asked 6, pass 3, trigger 3, yes 2}`;
  call wire `call.alm_admit 1`, `call.alm_c3_received 60`, `call.call_roster_resync 1`.
- B: `mesh_media_dial_started 1`, `mesh_media_link_up 1`,
  `mesh_media_standing_room_member 1`, `mesh_advertise_reask_{asked 4, pass 2, trigger 2,
  yes 2}`; call wire `call.alm_admit 1`, `call.alm_c3_received 60`,
  **`call.call_key_not_held 7560`**.
- `mesh_media_no_standing`, `mesh_row_unsolicited`, `blob_wire_candidate_*`: 0 / absent on
  both.
- B's own `group_view` of the room is the founder alone (`roster: [A's key]`) while A's
  seats B (P2 of rev 9/10, still open).
B holds no stream key for A's publisher: `VoiceKeys::holds` (publisher node -> A's voice ->
A's epoch key in edge's room-key store) is false for every frame. The same call path PASSES
in `rooms_private_binding_v62` step 7, where chat rows and A's key grant have reached B first;
in this test the call is opened right after seating, with no chat. Owner: open between
PERSIST (P2: B's node does not count A's widening, so B may not hold/open A's
`key_grant:epoch:v1` for itself) and SERVER (the join does not wait for, or re-check, the
publisher's epoch key). Next step: on B at join, read whether A's `key_grant:epoch:v1` naming
B's room key is held and opened.

**Still open from rev 11:** P2 above.

## 6. The release-gate rungs that stay red

By Eric's decision these four stay RED, neither ignored nor weakened: **proof to rebuild on
v62/47**.

| rung | why red |
|---|---|
| `planes::gate_erasure_noise_floor` (and `ladder::gate0_the_unproven_gaps_are_still_gaps`) | its proof `tests/noise_floor.rs` was deleted in rev 5. Persist `14132457` restored trace erasure (`delete_traces_for_agent_id_hash`), so a v62 proof can now be written |
| `planes::gate_signed_row_integrity` | proof file deleted in rev 5, no v62 replacement |
| `planes::gate_kex_hybrid_and_occurrence` | same |
| `planes::gate_identity_is_derived_never_claimed` | same |

Also red, by state: `substrate::gate_substrate_pins_at_target` and
`substrate::gate_no_substrate_rev_pin_at_release` (persist and edge on revs; persist
`v62.0.0` is tagged, edge not yet). `ffi_symbols::every_ffi_symbol_survives_into_the_built_cdylib`
reads `target/release/libciris_server.so`, absent in this target dir: it reports SKIP.

## 7. Wheels

Both built with maturin through the build scheduler (`--release --strip --offline
--auditwheel skip -i python3`), from `f8d948d1` + the `final_genesis` id change of
`3ee3a5c8` (test-anchor code only; the release wheel's source is the same).

| | release | test-anchor |
|---|---|---|
| features | `[tool.maturin]`: `extension-module` | `-F extension-module,test-anchor` (`-F test-anchor` alone replaces maturin's feature list, builds no pyo3 module and fails in cffi) |
| path | `/tmp/claude-1000/ciris06-wheel/ciris_server-0.5.255-cp310-abi3-linux_x86_64.whl` (replaced rev 11's `73376536...`) | `/tmp/claude-1000/ciris06-wheel/test-anchor/ciris_server-0.5.255-1testanchor-cp310-abi3-linux_x86_64.whl` (build tag `1testanchor`; contents identical to maturin's output) |
| sha256 | `49033e77b892ae9acf9da6a1be70ea73f2288fe2c87ffb5d1b7215118da07a0b` | `053cfcabab124a1ed78030c9c4ab88797e108b2ebe6cd0c2c051a7aef09db146` |
| size | 26,416,875 bytes | 26,978,770 bytes |
| build | 1006 s, memory peak 7.13 GB | 930 s, memory peak 7.38 GB (separate target dir) |
| `ciris_verify_*` defined | 89 | (not counted separately) |
| Requires-Dist | `ciris-client>=0.5.244,<0.6` | same |
| smoke (fresh venv, `pip install --no-deps`, `python -I tests/python_module_smoke.py`) | SMOKE OK, checks 1-14; `_test_anchor` False, no `_test_claim` | SMOKE OK with `CIRIS_SMOKE_EXPECT_TEST_ANCHOR=1`: the probe end to end |

Version stays `0.5.255` (the crate version, not bumped in 0.6 revs).

## 8. Flat tokens the client shows: plain-English fallback

One table for the flat (dotless or constant) tokens the server answers and the client must
render. Proposed English; none of these is in the client bundle yet.

| token | where | English |
|---|---|---|
| `files_chunked_not_served` | a file over 1 MiB (chunked) | This file is too large to send in this version. |
| `erasure_not_in_62` | an erasure route the store does not serve | Erasing this isn't available on this node yet. |
| `blob_no_candidate_holder` | a file read: no device that holds the bytes can be asked yet | The file isn't on this device yet, and no device that has it can be reached right now. |
| `blob_not_held` | a file read: the device asked does not hold the bytes yet | The device that should have this file doesn't have it yet. |
| `waits_on_key_covering_record` (new) | a file read waits on a row held on a key with no record covering its time | This file is waiting for its sender's key details to arrive. |
| `waits_on_key_proof` (new) | a file read waits on a row whose key is not yet proven | This file is waiting for its sender's key to be confirmed. |
| `call_room_has_no_key` | a call in a room with no room key (a public room, or none held) | This room can't hold a call yet. |
| `mailbox.envelope_invalid` | the mailbox refused a sealed envelope | That message couldn't be sent. |
| `auth.claim.waits_on_key` | a claim held on a key | The claim is waiting for your key details to arrive. |
| `auth.claim.waits_on_key_covering_record` (new) | a claim held: no record of the signer covers its time | The claim is waiting for your key details to arrive. |
| `auth.claim.waits_on_key_proof` (new) | a claim held: the key is not yet proven of its issuer | The claim is waiting for your key to be confirmed. |
| `auth.claim.waits_on_rows` | a claim held on rows not here yet | The claim is waiting for records that haven't arrived yet. |
| `auth.claim.held` | a claim held for another reason | The claim is waiting and hasn't taken effect yet. |

## 9. What is left

- F1: the rule for a lone removal in a small majority room (kernel / Constitution), then
  the test's step 5 expectation; a moderator-removal producer in persist if the rule allows
  one.
- F2 / P2: B's node counting A's widening; the call join and the publisher's epoch key.
- Kernel 0.6.0 known limit (coordinator, 2026-12-01): it ends a lone-holder duty seat (the
  founder's sole `moderate` seat) on its conferrer's withdrawal; persist v62.0.1 / kernel
  0.6.1 fixes it with no API change.
- The final re-pin: persist `tag = "v62.0.0"` with the edge sha that pins it.
- A ciris-client release carrying the eleven English texts (and the table in §8), then the
  pyproject floor; the strict gate is green only against that bundle.
- The four proof-less rungs (§6).
- `KERNEL-PENDING(profile-digest)` (amendment verdict), as rev 10.
