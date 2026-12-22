# 0.7.7 package "calls": report

None of this was compiled or run (RULES: no cargo, no test runs). Everything below is checked by reading only.

## 1. Per issue

**#1082: DONE.** A join no longer answers 200 for a call the node is leaving or has left: it waits until the node's switch to the other call (`give_way`) has finished. A frames socket opened during a switch waits for it too, and opens on the new call instead of getting 409 `call.not_joined`.

- New per-room tracking, `GiveWays`, records each switch in flight. `give_way` marks the room from its start until the other call is joined (or the join fails).
- `Calls::join`, the route's entry point, waits out a switch in flight before it joins (bound `GIVE_WAY_WAIT`, 5 s).
  - After joining it waits again, then answers with the call the node is in at that point (`join_answer`).
  - If a switch was in flight and its join failed, leaving the node in no call, the join answers 503 `call.plumbing`.
- The old join body is now `pub(crate) join_now`. `give_way` calls `join_now`, so it never waits on its own switch.
- The row-join probe loop in `join_now` returns as soon as a switch is in flight. This stops it from also leaving "empty" and opening a third call while the switch's own join runs. The wrapper then answers with the call the node lands in.
- `frames_socket` waits up to `SOCKET_GIVE_WAY_WAIT` (2 s) for a switch in that room, then takes the room's current call. A socket still serves exactly one call (#1036).
- **Not done:** the issue's optional step 1, where the last person to leave tells the opener the call is empty. It changes the wire protocol, so I left it (see section 8).

**Ring loop review (scoped extra, edge 47.6 `Waiting`): nothing wrong, nothing changed.**

- A ring whose only outcome is `Waiting` has no recorded outcome (`src/rooms.rs` records nothing for it).
  - `read_outcomes` changes a target from "ringing" only on no_route, expired or rate_limited, so a parked ring stays "ringing".
  - `ring_again` resends only `unreachable` targets, so no second ring is sent beside a parked one.
  - `start_ring` and `ask_who_is_in` send once.
  - `send_word` and `repeat_word` read `None` (and "pending") as `Again::Wait` and do not resend.
- When the ring's time runs out with only `Waiting` so far:
  - `still` stays true until `RING_TIMEOUT`.
  - The caller then gets `no_answer {why: unreachable}`, because the ring was never delivered and `somebody_unreached` holds.
  - The node leaves the call and sends `End` to the targets still marked "ringing". That `End` is a new word, not a second ring.
- `decline_ring` reports `caller_told: false` while its word is parked.
- One thing I could not check by reading: whether edge delivers a parked ring and the later parked `End` to the same recipient in the order they were sent.

## 2. Files changed

- `src/call_routes.rs`
  - Adds `GiveWays`, the guard `GiveWay`, `JoinAnswer`, `join_answer`, `call_after_give_way`, `GIVE_WAY_WAIT` (5 s) and `SOCKET_GIVE_WAY_WAIT` (2 s), and a `give_ways` field on `Calls`.
  - `join` becomes a wrapper that waits out a switch; the old body is `join_now`.
  - Adds the probe-loop guard and the frames socket wait.
  - Adds 3 unit tests.
- `src/call_ring.rs`: `give_way` holds the guard from its start until the other call is joined, and calls `join_now`.
- `harness/scenarios_077/calls_scenarios.py` (new): scenario `both_press_again_077`.

## 3. Tests written

Unit tests in `src/call_routes.rs` (tokio tests, real time):

- `a_join_answered_during_a_give_way_names_the_call_the_node_moves_to`
  - A simulated switch leaves call 1 and joins call 2 after 300 ms. In the gap, `call_after_give_way(GIVE_WAY_WAIT)` returns call 2.
  - `join_answer` gives:
    - "the call now" for a join that answered call 1 while the node is in call 2;
    - "as joined" when the ids match;
    - "gave way and lost" for no call after a switch;
    - "as joined" for no call and no switch (the person hung up).
- `a_frames_socket_opened_in_a_give_way_opens_on_the_new_call`
  - With a 560 ms gap, the socket's lookup returns the new call within `SOCKET_GIVE_WAY_WAIT`.
  - A switch in another room does not delay it (under 200 ms).
- `a_give_way_that_does_not_finish_holds_the_socket_only_to_its_bound`
  - The wait gives up when its bound runs out, and then returns None (the real refusal).
  - Two switches in one room stay in flight until both finish.

These tests exercise the helpers that the route and the join call, not a full `Calls` instance: building one needs a whole node.

Harness scenario `both_press_again_077`. Topology `pair-codes-only`; stages `boot claim codes codes_chat both_press_again_077`.

- **The call before:** A rings and B answers. Both must end in one call and hear each other. Then the opener leaves first and the other right after (the issue's step 1 order; the opener is read from the node's `ciris_field: call joined … opened=true` log line).
- **6 rounds:**
  - Both press call at once (two threads released by a barrier; the skew is recorded in ms).
  - Each socket opens straight after the 200 and follows the call the join named.
  - On `call_replaced` the socket is closed and a new one opened for the call it names, as the app does.
- **A round fails when any of these happens:**
  - a press is not answered 200;
  - a socket is refused after a 200 join or after a reopen (`socket_refused_NOT`);
  - a member's call ends for any reason other than `replaced` (`thrown_out_NOT`);
  - the join named a call other than the final one, and that socket never said `call_replaced` naming the final one (`join_named_left_call_NOT`);
  - the two nodes are not in one call within 20 s (`same_call_NOT`, via `cs._same_call`);
  - either member does not hold a socket of the shared call, or does not hear a frame from the other on it within `min(arrive_wait, 45)` s (`heard_NOT`).
- **Helpers it relies on but that I could not check by running:**
  - `cs._same_call`, `cs._short`;
  - `WebSocket` (open, recv, send, close), `wait_for`, `_ringing`, `_people`, `Node.api`, `Node.grep`.
  - It does not use `cs._sock` or the built-in `Sock` (CIRISHarness#103).

## 4. New reason ids, routes, feature words, settings

- **Reason ids:** none new.
- **Routes:** none new. Two changed in behaviour:
  - `POST /v1/chat/{room}/call` may wait up to 5 s before and after the join while a switch is in flight. It now answers with the call the node is in at that point. It can also answer 503 `call.plumbing` (an existing id) when a switch's join failed.
  - `GET /v1/chat/{room}/call/frames` may hold the request up to 2 s while a switch is in flight before it opens or refuses.
- **Feature words, settings:** none.

## 5. Substrate calls added

None.

## 6. Edits outside my area

None: no `src/lib.rs`, `src/compose.rs`, `Cargo.toml` or workflow changes.

## 7. Not verified

- None of the Rust is compiled. Points to check at the build:
  - deref coercion of `&Arc<StdMutex<…>>` to `&StdMutex<T>` in the tests' `lock(&call)`, and of `&Arc<GiveWays>` in the `call_after_give_way` calls;
  - that the futures holding the `GiveWay` guard across awaits (in `give_way`, on the ring receiver task) are `Send`;
  - the tuple match in `join` after `now` is moved.
- The scenario's `join_named_left_call_NOT` check can, rarely, fail falsely. If a switch begins in the few milliseconds between the join's 200 and the socket opening, the socket waits and opens on the new call without a `call_replaced`.
- If a switch's join fails and the switch has finished before the join reads it, the join can still answer for the old call. The window is narrow.
- `SOCKET_GIVE_WAY_WAIT` is 2 s, longer than the issue's "about a second". The longest gap in the records was 560 ms, and a loaded device is slower.
- The scenario assumes:
  - received media frames carry the sent payload verbatim (the built-in scenarios rely on the same);
  - the `ciris_field: call joined … opened=` log line exists (taken from `cs._rejoin`).
- Whether edge delivers a parked ring and a later parked `End` to one recipient in the order they were sent (section 1).
- I did not count switches in flight in `calls_joined_now`. A host deciding whether to sleep still sees no call for the moment between the leave and the start of the switch's join.

## 8. Questions

- The issue's step 1: should the last person to leave an empty call tell its opener the call is empty, so that the opener's row is not rejoined? It needs a new word on the wire, so I left it for a decision.
