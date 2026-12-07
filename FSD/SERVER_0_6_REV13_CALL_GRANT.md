# Server 0.6 rev 13: the call's epoch grant (F2) and the removal rule (F1)

Branch `feat/0.6-v62-47`. Rev 12 ended at `04aab95e`. No pins moved (edge `80bab6d9`,
persist `ba3b1580`, kernel `c2528757` through persist).

## 1. Commits

| commit | what |
|---|---|
| `39d5941d` | a call installs the held epoch grants (F2); `calls_two_node_v62` witnesses each layer on failure (or with `CALLS_WITNESS=1`) |
| `e23d2aee` | F1: step 5 asserts kernel 0.6's removal rule (two-member cases: 409 `community.quorum_pending`); a third-member case; the `RoomsHost::remove` comment states the rule correctly |
| (this commit) | this file |

## 2. F2: `calls_two_node_v62::a_call_across_two_nodes_below_the_owner_gate` step 5

Rev 12: media link up both ways, B dropped every chunk, `call.call_key_not_held 7560`.

### 2.1 Evidence at step 5 (first run at `04aab95e` + instrumentation only), verbatim

Room `group-LPxysjPx...`; A's voice `...ntTev7qf...`; B's voice `...PbeNVSRz...`; B's node
`...vFA56M3Y...`.

- A's current epoch: `Ok(1)`.
- **(a) B's STORE holds A's grant.** Grants about B's voice:
  - on A: `Ok(1)`: `484849bf...972d (iss, community, minter, epoch) Some(("...ntTev7qf...", Some("group-LPxysjPx..."), Some("...ntTev7qf..."), Some(1)))`
  - on B: `Ok(1)`: the same row `484849bf...972d`, the same `(A's voice, the room, A's voice, 1)`.
  - **B's edge room-key store holds A's epoch 1 key: `Some(false)`.**
- **(b)** `may_receive on A (484849bf...972d, B's node): Ok(Yes)`.
- **(c)** A `[mesh_advertise_reask_asked 6, _pass 3, _trigger 3, _yes 2]`; B `[mesh_advertise_reask_asked 4,
  _pass 2, _trigger 2, _yes 2]`. No `mesh_repl_withheld*` or `mesh_repl_reask*` counter is
  present on either node (none emitted).
- **(d)** `group_view` on A and on B: `roster: {"...PbeNVSRz...", "...ntTev7qf..."}` (both seat B);
  `wrap_set` on A and on B: `Ok([B's voice, A's voice])`. (Rev 12's "B's view is the founder
  alone" was read at step 1, before the widening reached B; by step 5 it has.)
- **(e)** on B: widening `e1217393...` held 1 statement, `row_concluded Ok(true)`, `lacks Ok([])`;
  acceptance `1f71c847...` held 1, `row_concluded Ok(true)`, `lacks Ok([])`; `may_receive` on A
  for both to B's node `Ok(Yes)`.
- call wire: A `call.alm_admit 1, call.alm_c3_received 61, call.call_roster_resync 1`;
  B `call.alm_admit 1, call.alm_c3_received 61, call.call_key_not_held 7566`.

### 2.2 Verdict: SERVER (fixed)

Not edge, not persist: the grant reached B's store and A answers Yes; P2 does not bite
here. Edge's `VoiceKeys::holds` reads edge's in-memory room-key store
(`Rooms::holds` -> `keys_under`), which only `install_room_grant` fills. In the server the
only caller of `install_grants` was `RoomsHost::messages`. The binding test reads messages
(steps 4 and 5) before the call, so the grant was installed; the calls test opens the call
right after seating with no message read, so it never was.

Fix (`39d5941d`):
- `RoomsHost::install_held_grants(room, person)` (public): installs every held
  `key_grant:epoch:v1` addressed to the person's voice in the room.
- `Calls::join` calls it before edge's `join`.
- `install_keys_while_live` (spawned per join): every 500 ms while this call is current, if
  edge's `call_key_not_held` grew, installs again (a publisher's grant landing after the
  join, or a publisher's new epoch).

After the fix, with `CALLS_WITNESS=1`: `B's edge room-key store holds A's epoch 1 key:
Some(true)`; step 5 `B received a 3000-byte video frame from A`; step 6 PASS.

## 3. F1: `rooms_private_two_node_v62` step 5

### 3.1 The kernel's rule (ciris-kernel `c2528757`, `crates/ciris-kernel/src/seat.rs`)

For a counted removal (`SeatKind::Unseat`) of a roster seat (`member`) over a community
whose protocol is `majority`:
- `policy_in_force`: `Policy::Strict(1, 2)` (more than half);
  `base_excludes_target = Unseat && proto != Unanimous` ("the member being removed is not
  counted"): the count's base is the members LESS the removed key, and the removed key is no
  voice (`seat_rule` ~l.8748: `drop_to`, `mem.filter(!to.contains)`);
- `floor = community_floor(law) = max(law.removal_floor, COMMUNITY_FLOOR = 2)`:
  `removal_floor_met` needs at least two voices that are members other than the removed key
  (CC 4.5.13 "In a community the floor is never fewer than two voices"; CC 3.1.3.2 "one
  signature never removes");
- voices are counted by person (one per person).

So in a two-member room {A, B}: the base is {A}, the voices besides B can be at most one,
the floor of two is never met: **A cannot remove B, and B's own signature does not help (B is
no voice of its own removal)**. This differs from persist's note ("B's own voice is
needed"): the kernel excludes it. In a three-member room {A, B, C}, removing B takes A and C
(two of the base {A, C}, floor two).

Moderator path: `lone_removal` (CC 4.5.13) concludes a moderator's lone removal only of an
`AGENT` seat (an AI agent's key) held at the row's head, by a signer holding `moderate`
there. A person's `member` seat has no lone-removal path. None was added here.

### 3.2 The tests

- Both two-member cases (HTTP and below the gate) now assert at step 5: 409
  `community.quorum_pending`; persist `pending_of` on A names the removal with A's voice
  alone (e.g. `Pending { row: RowId(9ac5087ee59a), leaf: "removal", voices: [A's voice] }`);
  B stays on A's roster; A's next message is under the SAME epoch (no epoch closed); B reads
  it.
- The three-member removal case cannot be written yet: the server cannot seat a third
  member of a majority room. Admission is a strict majority of the members (the key seated
  no voice): with {A, B}, A's lone widening of C is 1 of 2. The server writes a widening
  with the inviter's voice only and has no verb for a member's further voice on a pending
  widening or removal (`further_voice` is used only for occurrences and bindings).
  New case `a_third_member_of_a_majority_room_waits_on_a_second_voice` asserts this:
  A's roster stays two, `pending_of` on A:
  `[Pending { row: RowId(2003173c0c79), leaf: "widening", voices: [A's voice] }]`.
  It fails (saying so) the day a third member is seated, which is when the three-member
  removal case is written.

Owner of what is left: SERVER (a further-voice verb for a pending widening/removal, and
closing the epoch when a removal concludes later on another member's voice); the
Constitution/kernel for any lone removal of a person by a `moderate` holder.

## 4. Tests

Each through the build scheduler (`GRACE_SCHED_OWNER=cirisserver`, critical,
`CARGO_BUILD_JOBS=2`), `--test-threads=1`, at `e23d2aee`.

| test | result |
|---|---|
| `calls_two_node_v62` (both cases) x5 | PASS 5/5 (13-16 s per run). Below the gate: step 5 a 3000-byte frame, step 6 stream end; wire: 20 whole 6000-byte frames |
| `rooms_private_two_node_v62` (3) | PASS 3/3 (87 s): HTTP and below the gate step 5 = 409 `community.quorum_pending`; the third member waits on a second voice |
| `rooms_private_binding_v62` x1 | PASS, steps 0-7 (35 s) |

Each two-node run logs a `tokio-rt-worker` panic at persist `src/host/rt.rs:322` ("blocking
task cancelled by runtime shutdown") after the test body returns, at runtime teardown; the
tests pass. It also appears in the pre-fix run (§2.1), so it is not from these changes.

## 5. What is left

- A further-voice verb (second member's voice on a pending widening or removal), then the
  three-member removal case; the epoch close on a removal that concludes after the 409.
- Rev 12 §9 otherwise unchanged (final re-pin, client release with the English texts, the
  four proof-less rungs, `KERNEL-PENDING(profile-digest)`).
