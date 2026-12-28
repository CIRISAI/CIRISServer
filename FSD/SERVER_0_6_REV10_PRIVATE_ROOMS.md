# Server 0.6 rev 10: private rooms by the in-room owner binding

Branch `feat/0.6-v62-47`. Pins at the end of this rev: ciris-edge `0eeba224`
(release/47.0, gate green; library identical to `b438479b`), ciris-persist `1829f8bd` (`v62/candidate`, kernel
`kernel-v0.5.6`), CIRISVerify `v23.9.0` (`5deb3b44`) for ciris-verify-core,
ciris-verify-ffi, ciris-crypto and ciris-keyring. The lock holds one of each.

## 1. Pins

| commit | what |
|---|---|
| `7af68ddc` | edge release/47.0 `c84d8469` (late-joiner re-ask), persist `9d519b23` (Verify v23.8.2) |
| `58dc5951` | edge `b438479b` (work/47.0), persist `1829f8bd`, every CIRISVerify crate at v23.9.0 |
| `4b65abe9` | edge release/47.0 `0eeba224` (gate green; library identical to `b438479b`, an edge test fixture changed). The lock changes only ciris-edge's source rev (a `bindgen` itertools re-resolution cargo made alongside was restored by hand) |

`d9e61815` (the first sha named for this rev) was never pinned: the coordinator replaced
it with `c84d8469` before the re-pin.

## 2. What changed in the server

### 2.1 Persist's Python module (P5 closed)

`src/python.rs` calls `ciris_persist::ffi::pyo3::register` (public again at 9d519b23) on
`_native` and on the `ciris_server.persist` submodule: `Engine`, the exception types and
persist's module functions (`reset_engine`, `engine_teardown_wait`,
`engine_teardowns_in_flight`, `set_caller_scope`, ...). The server's own registration
(rev 9) is gone. No code names `persist_field_conformance` or `attestation_wire_hash`.
`python/ciris_server/__init__.py` lists the deferral functions and persist's module
functions in `__all__`.

### 2.2 KeyRecord issuer (P3 closed)

The device key's `key:record` is `ask::produce::key_record(&KeyRecord { issuer:
Some(person), .. })`. The hand-drafted `emit::key_record_payload` + `emit::draft_row`
is gone. Room-key records pass `issuer: None` with `RoomKeyFacts.voice: None`: the
server mints one room key per (person, room), a voice's FIRST key, whose voice is the
key itself (`iss` = its own identity reference; persist's `RoomFirst`, the voice
roster's founding row). A further key of a voice would name the voice in
`RoomKeyFacts.voice`, which takes precedence; the server mints none.

### 2.3 Deferrals (agent 3.0)

`src/agent_deferral.rs`, the 0.5 module ported onto persist's drafts:

| function | row | signed by |
|---|---|---|
| `emit_deferral_request(engine, deferral_id, reason_digest, room)` | `deferral:request:v1` (`deferral_id`, `reason_digest`; `sub` = the agent) | this engine's key (the agent's) |
| `emit_deferral_response(engine, bearer, ..)` / `sign_deferral_response(engine, wa, ..)` | `deferral:response:{approved,rejected}:v1` (`refs.answers` = the request, `deferral_id` and room the request's, `amendment_digest` on an approval) | the Wise Authority's own key: the node owner's pen from the owner session (`owner_signer_capsule::acquire`), never the node key, never a delegated session |
| `emit_identity_amendment(engine, amendment_digest, authorized_by, prev)` | `identity_amendment:v1` (`refs.also.cites` = the response, `refs.prev` the previous link, none on the base) | the agent's key |
| `deferrals_of(engine, agent)` | `ask::reads::deferrals_of` | |
| `deferral_rows(engine, ids)` | each held row's members | |

Python (same names the agent imports): `emit_deferral_request(deferral_id, task_id,
thought_id, reason_digest, domain_hint=None, room_id=None)`,
`emit_deferral_response(request_id, approved, bearer=None, amendment_digest=None)`,
`emit_identity_amendment(amendment_digest, authorized_by, request_id=None, prev=None)`,
`deferrals_of(agent=None)`, `deferral_rows(ids)`. The member lists are closed:
`task_id`, `thought_id`, `domain_hint` and `request_id` are accepted for the 0.5 call
shape and are not written. A `prev` of `template:<hex>` is refused `deferral.bad_input`
(persist 62's `refs.prev` names an amendment row).

Not done, on purpose: no amendment-authorisation verdict. The 0.5 rules ("one approval
authorises one amendment", the CC 3.1.5 check at the door) are removed. The kernel
(0.5.7 / 0.6) owns the chain verdict (`profile_contested`, `profile_unanchored`,
`amendment_digest_mismatch`); in 62.0 no amendment counts. `amendment_digest` is
carried as opaque bytes. `KERNEL-PENDING(profile-digest)` in the module marks where the
profile digest `SHA-256(["CEG-profile/2", d0..dn])` goes once the kernel's answer is
pinned.

### 2.4 Private-room delivery: the in-room owner binding

The rule (CC 3.1.3.2 via the kernel; persist 1829f8bd `ask::audience`): delivery goes
per ROOM KEY, never per person. A node receives a private room's rows when its own key
is in the wrap set, or it holds a CONCLUDED in-room owner binding: an owner binding at
`BindingScope::Community(room)` authored by a room key in the wrap set (author = the
room key, `sub` = the node), concluded by the node's own voice. The server uses only the
second: node keys are never in a wrap set (room keys are the members' device keys).

`RoomsHost::ensure_in_room_binding(voice)`:

1. `ask::produce::owner_binding(room key pen, node, OWNER_BINDING_INFRA_SCOPES,
   BindingScope::Community(room))`, signed by the room key, put;
2. the node's own voice: `ask::produce::further_voice(&statement, &node_pen)`, signed
   by the node's composite key, put. This is how an in-room binding concludes (persist,
   2026-12-01); `Engine::submit_owner_binding` is the federation binding's door and takes
   no other scope (it answers `owner_binding_not_at_federation`). Measured:
   `row_concluded` `Ok(true)` with 2 statements;
3. both statements are kept sealed beside the voice (`inroom/<room>` in the voices
   store) and carried where they are needed.

The founder writes it at founding; the joiner at acceptance, carried in the answer
envelope (`owner_binding`) in place of rev 9's person-authored room-scope binding (a
public room's answer still carries that one). The room key's `key:record` (its
voice-roster seat row: a voice's first key's record is the voice roster's founding row)
is written by `new_voice_for` and travels in the invitation (`inviter_record`), the
answer (`record`) and the binding rows.

`sub` is `Engine::local_derived_key_id` (the id the claim binds and edge asks
`may_receive` for); a node whose derived id differs from its identity reference is
logged at WARN.

`auth::ownership::node_owner` leaves in-room bindings out of the owner reading. Without
that, the first private room a node joined or founded gave it two "owners" (the person's
federation binding and the room key's in-room binding), `owner_reading` named none, and
every owner-gated route answered 403 `auth.owner_gate.node_unowned`
(`rooms_private_two_node_v62` HTTP, step 2, first pass).

How a private room is founded (asked by edge, 2026-12-01; it concludes at 1829f8bd +
Verify 23.9.0, `put_edition2_statement` answers Row/KeyPlane for both):
1. a fresh composite room key R for (person, room); its `key:record` by
   `ask::produce::key_record(KeyRecord { identity_types: ["user"], room:
   Some(RoomKeyFacts { room: <group id>, kem_xwing_pubkey, seat_commitment =
   room::seat_commitment(group, R.kid, person, nonce), voice: None }), issuer: None })`,
   self-issued, signed by R, put; the group id is derived first
   (`derive_group_id("community", [R], founded_at, nonce)`);
2. `ask::produce::found_room(pen = R, Founding { founders: [R "founder"],
   duty_holders: {moderate: [R]}, consensus "majority", membership "private", cites:
   [R's record row], voice: Some(R's record row) })`, signed by R, put;
3. R's in-room owner binding of the node (above).
No node key is on the roster. Every row is asserted at or after its signer's key
record (no backdating anywhere in the room, binding, deferral or ownership writers).

### 2.5 O1: the room-binding handshake, and the call media link

`src/room_binding.rs` and `RoomsHost::{advance_bindings, on_binding}`. The flows ride the
sealed mailbox, sealed to the addressee room key's `kem_xwing_pubkey` (as invitations and
answers are): `t: "binding"` carries `room`, `from` (the sender's room key) and `sealed`,
Verify's `RoomSealed`. Rows the reader needs go first in `t: "rows"` envelopes (packed
under 40 KiB each, under edge's 48 KiB `MAX_SEALED_LEN`): the sender's in-room owner
binding, its room key's record, the person's record and the person's device rows.

1. claim: the joiner's answer carries `RoomSealed { claim: {person} }`; the inviter's
   own claim rides its challenge;
2. challenge: for each claim heard and not yet opened, `binding_challenge` to the
   `room_binding_xwing_pubkey` of a live device of the claimed person
   (`seats::devices_of`); the secret is kept (`OpenedBindings::pending`). A claim whose
   person has no live device held yet waits for the next mail pass;
3. confirmation: `binding_challenge_secret` under the person's binding key,
   `binding_confirm` with the opening (person, the seat nonce of the room key's
   commitment) to the challenger's room key;
4. the challenger opens it (`OpenedBindings::open_confirmation`, `binding_open`).

Both sides run it, so each opens the other. `node_of_room_key(room, R)`: the binding
opened here for R → a live device of its person carries the binding key → R's concluded
in-room owner binding (a carried row noted per (room, R), checked against the store:
authored by R, `community_id` = the room, `row_concluded`) → its `sub`. Rev 8's step 4
(the device occurrence's route row) is gone: the device occurrence carries no transport,
so it never resolved.

The call code already took a node only from `node_of_room_key` (the ring handler, the
answer, the roster); it now resolves. The test stand-ins are gone: the `extra` voice
handed to `Calls::join` when B was not seated, and the step-5 stop when no binding was
open. The production `extra_ring` parameter stays (no caller passes one). Edge's
`EDGE-WORKAROUND(end-call-drops-the-signed-end)` and
`EDGE-WORKAROUND(callee-answers-before-join)` stay (edge's to remove).

Production reads the mailbox when the owner's chat routes are read (`read_mail`); the
binding flows advance on those passes. There is no background mail loop yet.

### 2.6 File reads wait by edge's tokens

`RoomsHost::pull_blob` reads the pull's events: the last `Parked` cause, when it is
`ParkCause::NoHolder` or `Waiting(Other("blob_no_candidate_holder"))`, or
`Waiting(Other("blob_not_held"))`, is the read's wait. A read whose bytes are still not
held answers 409 with that token as its reason (`blob_no_candidate_holder`,
`blob_not_held`), never a 500. Otherwise 404 `files.bytes_not_held` as before. The server
still pulls on read (edge does no automatic pull on the real store). A pull still
parked when the read stops waiting (20 s) answers its last park cause for that row
(remembered per row: a repeat pull of a parked row joins it and edge sends no new event),
else `blob_no_candidate_holder`. A withdrawn or recanted file answers 404
`files.bytes_not_held` without a pull (`ask::blobs::cut_if_withdrawn` first).

A private file row states the SEALED blob's length as its `size` (the bytes at its
digest). Rev 9 stated the plaintext length; edge plans the pull's stored length from it
and counted the pulled blob bad (`blob_pull_bad_total: 1`, plan `stored_len 3000` for a
3031-byte sealed blob).

### 2.7 Edge is woken after every local write

`mesh_runtime::wake_store()` / `MeshRuntime::store_changed()` / `RoomsHost::wake()` call
edge's `MeshHandle::store_changed` after: every `RoomsHost::put` (acceptance, widening,
key grants, room-key and device key records, the device occurrence and its voice, owner
bindings including the in-room one, content rows), every carried row
(`admit_carried`: the invitation's rows, the answer's rows, binding rows), every
`put_file_bytes`, the claim's person key record and owner binding
(`auth::ownership`), owner-request key records, attested key registrations, and the
deferral rows. Without it a row is noticed only at edge's next repeating pass (30 s after
link-up, then doubling).

### 2.8 Held reasons as flat tokens

`OwnershipError::Held { token, detail }`: when persist holds the claim's owner binding
(`VoiceOutcome::Waiting`), the claim answers 409 with a flat token by persist's reason:
`auth.claim.waits_on_key` (`waits_on_key`: a statement signed earlier than its signer's
key record, or by a key not yet proven of its issuer; persist's next candidate
`ff5d429a`), `auth.claim.waits_on_rows`, else `auth.claim.held` (`POST /v1/setup/root`;
`claim_remote`'s upgrade answers 409 with the token leading the message). Rev 9 answered
500. No other server surface shows a voice status or held reason.

No server writer signs before its signer's key record: every room key, device key and
person key record is put before the first row that key signs, and every `asserted_at` /
`founded_at` is taken from the clock after it (no `now - N` in the writers or in these
tests' fixtures).

## 3. Tests

Each named test file through the build scheduler (`cargo test --test <name> --
--nocapture --test-threads=1`), loopback, homes under /tmp/claude-1000. Pass 1 at edge
`b438479b` / persist `1829f8bd`; pass 2 at edge `0eeba224` (library identical) after the
fixes of `9658cf33`. Edge's re-ask counters are printed where delivery is asked.

| test | pass 1 | pass 2 | layer of a failure |
|---|---|---|---|
| `deferral_v62::request_approved_response_amendment_read_back` (new) | PASS | PASS | |
| `claim_v62::a_node_is_claimed_and_owned_on_v62` | PASS | PASS | |
| `self_key_record_v62` | PASS | not re-run | |
| `setup_first_run` (10) | PASS 10/10 | not re-run | |
| `mesh_two_node` | PASS | not re-run | |
| `rooms_public_v62::a_public_room_on_one_node` (HTTP) | PASS | PASS | |
| `rooms_public_v62::…_below_the_owner_gate` | FAIL: a withdrawn file read answered the wait `blob_no_candidate_holder` | PASS | SERVER (fixed: `cut_if_withdrawn` before any pull) |
| `rooms_v62_rev9::the_device_occurrence_is_live_on_its_own_node` | PASS | PASS | |
| `rooms_v62_rev9::an_invitation_is_declined_by_a_row` | PASS | PASS | |
| `rooms_v62_rev9::private_room_chat_and_file_reach_the_member_not_a_stranger` | FAIL step 2: B holds 0 chat, 0 grants; A answers `may_receive(chat row, B) = Ok(Yes)` | **PASS** (steps 1-8: B reads the chat row; B pulls the sealed blob, digest checked, opens it under the room key; C holds nothing, its pull does not complete; the bytes are cut on withdraw) | EDGE (pass 1, see E4) |
| `rooms_v62_rev9::public_room_chat_and_file_reach_the_member_not_a_stranger` | steps 1-7 PASS (B pulled the public file: E1 closed once); step 8 FAIL (the server's withdrawn-read regression) | FAIL step 6: B's pull parks `blob_no_candidate_holder`; A answers `may_serve(B) = Ok(Yes)` | EDGE (E5) |
| `rooms_v62_rev9::a_late_joiner_reads_an_earlier_row_public` (was the E2 gap) | FAIL: B holds 0; A `may_receive = Ok(Yes)`; A reask `asked 1, pass 1, trigger 1` | FAIL: same; A reask `asked 1, pass 1, trigger 1, yes 1` | EDGE (E4) |
| `rooms_v62_rev9::a_late_joiner_reads_an_earlier_row_private` | FAIL: B holds 0; A `may_receive = Ok(Yes)`; A reask `asked 3, pass 1, trigger 1` (no yes) | FAIL: same counters | EDGE (E4) |
| `rooms_private_two_node_v62::a_private_room_across_two_nodes` (HTTP) | FAIL step 2: 403 `auth.owner_gate.node_unowned` | FAIL step 4: B never reads A's message (404 `community.not_found`); B holds `chat:message:v1: 0, key_grant:epoch:v1: 0, membership:widening:v1: 2` | pass 1 SERVER (fixed: in-room bindings left out of the owner reading); pass 2 EDGE (E4) / PERSIST (P2, as rev 9) |
| `rooms_private_two_node_v62::…_below_the_owner_gate` | FAIL step 4 (same holdings) | FAIL step 4 (same) | EDGE (E4) / PERSIST (P2) |
| `calls_two_node_v62::media_across_two_nodes_on_the_call_wire` | PASS (20 whole 6000-byte frames, `TrackEnded {leave: true}`) | PASS | |
| `calls_two_node_v62::a_call_across_two_nodes_below_the_owner_gate` | FAIL step 4; steps 0-3 PASS: the bindings open both ways (step 1b), A opens the call, B hears `call_ringing` with `by.node` = A's node (rev 9: `null`) | FAIL step 4 (same) | B's own roster lacks B (`call.not_a_member`): the widening did not reach B. EDGE (E4) / PERSIST (P2) |
| `rooms_private_binding_v62::a_private_room_seats_the_joiners_node_by_the_in_room_owner_binding` (new) | 10 runs while fixing, all at persist 1829f8bd: steps 0-2 PASS every run; step 3 PASS in 9 of 10 (run 1 hit the server's device-filter bug, fixed in `c2978139`); step 4 PASS in 4 of the 9 runs that reached it; step 5 FAIL in all 4 runs that reached it; steps 6 and 7 PASS in both runs that ran them (step 5 is recorded and the test continues) | the last run (10) hit step 4 | step 3 SERVER (fixed); step 4 EDGE (E4); step 5 EDGE (E5) |

Best run of the new test (run 8 of 10, after the sealed-size fix), verbatim per step:
step 3 both bindings opened and resolved (A resolves B's room key to B's node, B
resolves A's to A's); step 4 B reads the row written before it was seated and the one
after; step 5 B's read answers 409 `blob_no_candidate_holder`; step 6 C holds none of the
rows and its pull did not complete (`Err(Elapsed(()))`); step 7 B hears the ring with
`by.node` = A's node, joins, and receives a 3000-byte frame from A over A's media link to
B's node (`A's media links ["…Gxcv8Aab…"]` = B's node).

Not run: the lib `call_` unit tests, `tests/release_gates.rs` (does not compile at the 0.6
pins, as in rev 8/9), the localization gate (rev 10 adds refusal tokens:
`blob_no_candidate_holder`, `blob_not_held`, `auth.claim.waits_on_key`,
`auth.claim.waits_on_rows`, `auth.claim.held`, `binding.*`; the gate's `--strict` will
want them), a wheel build (maturin) and a Python import of the deferral functions.

### 3.1 Private-room witness (persist's first), verbatim

From `rooms_private_binding_v62`, run 8 (A = the founder's node, B = the member's node, C = a
linked stranger; wrap set on A = A's and B's room keys):

```
WITNESS may_receive on A (early row, B's node urn:…Gxcv8Aab…): Ok(Yes)
WITNESS may_receive on A (late row, B's node): Ok(Yes)
WITNESS may_receive on A (late row, stranger C's node urn:…4N_CP3LY…): Err(Waiting { lacks: [RowId(3914716bfde9)] })
WITNESS may_serve on A (file row 77c8d95e…, B's node): Ok(Yes)
WITNESS may_serve on A (file row, stranger C's node): Err(Audience(Waiting { lacks: [RowId(3914716bfde9)] }))
WITNESS may_receive on A (file row, B's node): Ok(Yes)
WITNESS may_receive on A (file row, C's node): Err(Waiting { lacks: [RowId(3914716bfde9)] })
WITNESS may_receive on B (file row, A's node): Ok(Yes)
WITNESS may_serve on B (file row, A's node): Ok(Yes)
WITNESS edge port on B may_serve_blob(A's node): Ok(Waiting(Other("blob_not_held"))); blob_plan Ok(Ready(PlanHead { chunks: 1, plain_len: 3031, stored_len: 3031 }))
WITNESS on B: file_row_of Ok(Some(FileRow { size: 3031, scope: "community", sealed: true })); blob held Ok([false])
WITNESS blob counters A [("blob_wire_store_unavailable", 40)]
WITNESS blob counters B [("blob_wire_candidate_scan", 6), ("blob_wire_store_unavailable", 32)]
```

In other runs the stranger's answer was `Ok(No)` for the same question
(`may_receive on A (late row, stranger C's node): Ok(No)`, `may_serve … C: Ok(No)`), so the
answer to C varies between `No` and `Waiting { lacks: [one row] }` (P4, still open). The
private-room rule answers `Yes` for the member's node in every run, through the room key's
in-room owner binding; rev 9 answered `No`. P1 is closed at 1829f8bd.

## 4. Failures and owners

| # | owner | what | evidence |
|---|---|---|---|
| E4 | edge | A row persist places for a peer (`may_receive = Ok(Yes)` on the writer's node) does not reach that peer in about half the runs, for the late joiner and for rows written after the joiner is seated alike. The failing runs show re-ask passes with no `reask_yes`: the rows that make the answer `Yes` (B's in-room owner binding, A's widening) land on A by the server's local writes, each followed by `store_changed`, during or just after a pass, and no later pass asks again within 120 s | failing: A `mesh_advertise_reask_asked 6, pass 2, trigger 3` (no yes), `mesh_advertise_withheld 9`, `mesh_advertise_waiting 14`, `mesh_feed_class_unavailable 2`; B holds 0 statements of the early row, the late row and the widening, while A answers `Ok(Yes)` for each (`rooms_private_binding_v62` step 4 layers). Passing: A `reask_yes 3`. The same split shows in `rooms_v62_rev9` (late joiners, private chat) and `calls_two_node_v62` step 4 |
| E5 | edge | An inline file's pull parks `blob_no_candidate_holder` although the member's own store puts the holder in the audience | on B, edge's own `PersistStore::may_serve_blob(A)` = `Waiting(Other("blob_not_held"))` (edge's `in_audience` reads that as a candidate) and `blob_plan` is `Ready`; A answers `may_serve(B) = Yes` and holds the blob; B `blob_wire_candidate_scan 6`, `blob_wire_store_unavailable 32` (A 40: `holders_of`, `owed_blobs`, `received_by`, `audience` are `Unavailable` in edge's persist port at this pin). Private and public both: pass in some runs (rev9 private pass 2, rev9 public pass 1), park in others |
| E3 | edge | the two call workarounds stay (`EDGE-WORKAROUND(end-call-drops-the-signed-end)`, `EDGE-WORKAROUND(callee-answers-before-join)`) | unchanged |
| P2 | persist (with E4) | On the joiner's node the roster does not seat the joiner although it holds the widening rows (`membership:widening:v1: 2`), so `group_view` on B is the founder alone and B's call join is refused `call.not_a_member` | `rooms_private_two_node_v62` step 4, `calls_two_node_v62` step 4. In runs where E4 does not bite, B reads the room's rows (`rooms_private_binding_v62` step 4 PASS), so this may be E4's widening not arriving; to confirm with `ask::admit::lacks` on B for the widening in a failing run (the new test prints it: in the failing run B held 0 statements of the widening, `row_concluded` `Waiting { lacks: [the widening itself] }`) |
| P4 | persist | For a stranger, `may_receive` answers `Err(Waiting { lacks: [one row] })` in some runs and `Ok(No)` in others for the same question | §3.1 |
| P7 | persist (noted) | `ask::audience::peer_holds_one_of` gives every ownership row about the peer to `owner_reading`, in-room bindings included; a node that holds an in-room binding then has "two owners" for the PUBLIC-room owner path. The server's own `node_owner` now filters them (§2.4); persist's audience does not | read from `ask/audience.rs` at 1829f8bd; the server hit the same shape as 403 `auth.owner_gate.node_unowned` before its filter |

Closed in this rev: P1 (private-room delivery: `Yes` for the member's node by the
in-room owner binding), P3 (`KeyRecord.issuer`), P5 (persist's Python `register`), E1 for
a public file at least once (rev9 public pass 1), E2's "No is never asked again" (edge
re-asks now; E4 is what is left).

Server bugs found and fixed in this rev: the owner reading counted in-room bindings
(`9658cf33`); a private file row stated the plaintext size (`9658cf33`); the withdrawn
read answered a pull wait (`9658cf33`); a binding challenge went to the first live
device, which can be the person's genesis key with no binding key (`c2978139`).

## 5. What is left

- E4 and E5 (edge), P2/P4/P7 (persist). The new test's step 4 and step 5 are the
  witnesses.
- Persist `ff5d429a` (not yet pinned by edge): retractions cut file bytes when
  admitted, and `Engine::park_file_bytes` takes bytes before their row. The server's
  explicit `ask::blobs::cut_if_withdrawn` before a read stays until then; it becomes
  redundant at that pin. `waits_on_key` is mapped (§2.8).
- The amendment verdict and the profile digest (`KERNEL-PENDING(profile-digest)`), when
  the kernel's chain answer is pinned.
- A background mail pass: the binding flows advance only when the owner's chat routes are
  read (`read_mail`); a node nobody reads from does not answer a challenge.
- A wheel build and a Python smoke of `emit_deferral_*` / `deferrals_of`.
- `rooms_private_binding_v62` ran 10 times while fixing. Runs 9 and 10 were on the
  `9658cf33` source plus a temporary unscoped-pull experiment, which is now removed (step 4
  stopped both runs before step 5, so the experiment never ran). The §2.8 change was
  checked by `claim_v62` only.
