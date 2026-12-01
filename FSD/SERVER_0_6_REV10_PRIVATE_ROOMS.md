# Server 0.6 rev 10: private rooms by the in-room owner binding

Branch `feat/0.6-v62-47`. Pins at the end of this rev: ciris-edge `b438479b`
(edge `work/47.0`, pending edge's gate; edge moves release/47.0 to the same sha when
green; source equal to `c84d8469`), ciris-persist `1829f8bd` (`v62/candidate`, kernel
`kernel-v0.5.6`), CIRISVerify `v23.9.0` (`5deb3b44`) for ciris-verify-core,
ciris-verify-ffi, ciris-crypto and ciris-keyring. The lock holds one of each.

## 1. Pins

| commit | what |
|---|---|
| `7af68ddc` | edge release/47.0 `c84d8469` (late-joiner re-ask), persist `9d519b23` (Verify v23.8.2) |
| `58dc5951` | edge `b438479b` (work/47.0), persist `1829f8bd`, every CIRISVerify crate at v23.9.0 |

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
2. `Engine::submit_owner_binding(statement)` is asked first. At 9d519b23/1829f8bd it
   refuses any binding not at `cohort_scope: federation` (`self_at_login::owner_binding_shape`,
   `NotAtFederation`), so when the row is not concluded the node's voice is
   `ask::produce::further_voice(&statement, &node_pen)`, signed by the node, put. The
   outcome of the submit is noted on every run;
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
still pulls on read (edge does no automatic pull on the real store).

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
