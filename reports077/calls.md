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

## Round 2 (branch wip/077/calls-2): a stranded that comes before the node is let in

None of this was compiled or run. It was checked by reading only.

### What was written (all in `src/call_routes.rs`, plus the harness file)

- **The rule is a pure function, `stranded_step(&mut StrandedState, StrandedInput, leg_up, now) -> StrandedSay`.**
  - Inputs: `Stranded`, `JoinComplete`, `LegUp`, and `Tick` (the join's one wait has ended).
  - Outputs: `Nothing`, `Held`, `DroppedHeld`, `Stranded { held }`, `StrandedOver`.
  - Each `Joined` carries its own `stranded: StdMutex<StrandedState>`.
- **Hold.** A `Stranded` that arrives before the join completes is held (the first arrival time is kept).
  - At completion: if a leg to another node is already up (`others_linked()` is non-empty), the held one is dropped.
  - Otherwise ONE task per join starts at completion. It is spawned only when a stranded is held at that moment, and completion happens once. It sleeps `STRANDED_AFTER_JOIN` and then feeds `Tick`, but only if `serves(&j)` still holds, so it ends with the join.
  - On `Tick`: a leg that is up drops the held one; otherwise `stranded` goes out.
  - Any `LegUp` from another node before then drops the held one.
  - A `Stranded` after completion goes out at once, as before.
- **New constant `STRANDED_AFTER_JOIN`** = `Duration::from_millis(ciris_edge::call::core::STRANDED_AFTER_MS)` (5 s). Its doc says it stands in for edge's clock until edge measures from the join.
- **Take back.** On `CallEvent::LegUp` from another node, after a `stranded` went out, the node puts `{"type":"stranded_over"}` and clears "sent". A `stranded_over` never goes out without a `stranded` before it.
  - Key choice: `stranded` and `stranded_over` share the EventBox key `"stranded"`. `EventBox::put` removes an unread event with the same key, so an unread `stranded` is replaced by `stranded_over` and the client never draws the line.
  - Once the client has read `stranded_over`, a later `stranded` is simply queued.
- **Logs.** Four `ciris_field` lines, with room shortened by `field_log::short` and call as the first 6 bytes in hex, as `CallLog` does:
  - `call stranded held (not let in yet)`, with `join_waited_ms`;
  - `call stranded held dropped (a leg came up)`;
  - `call stranded held sent (no leg after the join)`;
  - `call stranded over`.
- **Docs.** The module doc's frames socket bullet now lists `stranded` ("this node has had no link to anyone else in the call for 5 s", counted from the moment it was let in) and `stranded_over`.
  - There is no other list of socket event types in this repo's `docs/`. The client's card (CSD-134) is in the client repo and was not touched.
- **Edge's `Stranded` → `j.events.put` direct path** is replaced by `stranded_input`. Nothing else changed.

### Where "join complete" comes from

- **The server side.** "Join complete" means the node was let into the call's group, at either of two places:
  - `src/call_routes.rs:1451`: `join_once`, when `wire.join` answered `JoinOutcome::Started` (the founder, or already in the group).
  - `src/call_routes.rs:1587-1591`: `on_wire_event`, at `WireEvent::Started`, the same place that clears `j.waiting` and sends `call_started`.
  - These are the same signals behind the `call_waiting`/`call_started` socket events and `state_of`'s `degraded`.
- **The edge side.**
  - `src/mesh/wire/call.rs:1190-1196` (v47.6.3 d7e3a1c): `begin` starts the call and returns `Wait(WAITING_LET_IN)` with `announce = true` when the node holds no epoch yet.
  - `call.rs:1755-1766`: the first keyed epoch (let in) emits `WireEvent::Started`.
  - The call core runs before the let-in, which is why `Stranded` (`src/call/core.rs:70`, `STRANDED_AFTER_MS`; raised at core.rs:1980-1991) can arrive first.

### Give-way check (item 5)

- **A join that waits for a give-way does not count as complete early.** The round-1 wait lives in the HTTP-level `Calls::join` wrapper and touches no `Joined`. Completion is set only by that `Joined`'s own `JoinOutcome::Started` or `WireEvent::Started`.
- **A held stranded is neither lost nor sent stale.**
  - A give-way creates a new `Joined` with a fresh `StrandedState`. The old one's state goes with the old call.
  - The old join's wait task checks `serves(&j)` before it sends, so a held stranded of a call that gave way never reaches any socket.
  - The new socket opens on the new `Joined`, whose events are its own.
- **One thing that is not new.** `on_wire_event` gives every edge event to whichever call the node holds now. A `Stranded` for the old call that edge raised after the new call was inserted would land on the new call: held if the new join is not complete, sent if it is. I did not change that routing.

### Tests

- **Unit tests** (in `call_routes` tests):
  - `a_stranded_before_the_join_completes_and_a_leg_within_the_wait_says_nothing`: held, then dropped by a leg after completion, and also dropped when a leg is already up at completion.
  - `a_held_stranded_goes_out_once_no_leg_came_up_for_the_wait_after_the_join`: not at 2.2 s, once at 5 s after completion, then taken back by a leg.
  - `a_stranded_after_the_join_goes_out_at_once_and_a_leg_takes_it_back`: also covers a second spell after `stranded_over`.
  - `stranded_over_never_goes_out_without_a_stranded`.
  - `a_stranded_over_replaces_an_unread_stranded_and_a_later_stranded_still_goes_out`: through `EventBox::put` itself.
- **No seam test.** No existing seam feeds `CallEvent`s to a join and reads the socket queue: `on_call_event` needs a whole `Calls`, meaning a node with a mesh. As asked, no mesh test was built.
- **Harness.** `both_press_again_077` gains `_never_stranded`: once a round's call works (one call, media both ways), no socket of either member may have carried `stranded`. It runs for the call before and for each of the 6 rounds.
  - How the events are read: each `Sock` has its own reader thread from the moment it opens, and every JSON text message it reads goes into `Sock.events`.
  - Sockets a line closed (a `call_replaced` move, or the hang-up) are kept in `Line.retired`, and `Line.events()` reads all of them.
  - The check runs right after the media check. A `stranded` arriving in the few seconds between that check and the hang-up is not caught.

### Not verified

- **Compilation**, in particular:
  - the `tokio::spawn` inside the sync `stranded_input`, which is always called from async code on the runtime;
  - `ciris_edge::call::core::STRANDED_AFTER_MS` being reachable (it is `pub const` in a `pub mod`, read at core.rs:70);
  - test access to `EventBox.waiting` and `Ev.v` (same module).
- **The leg tests.**
  - "A leg is up" at completion and at `Tick` is `others_linked()`, which is fed by `CallEvent::Reach`, not by `LegUp`. If `Reach` lags `LegUp`, the `LegUp` input itself still drops the held stranded.
  - The `LegUp` input counts a leg to any other node in the call. It does not check the attendee list, because edge's spell ends at any `LegUp`.
- **A completion before edge's 5 s.** Fixed in 2b, below.
- **The harness addition** has not been run.

### 2b: the node never says `stranded` earlier than 5 s after it was let in

This builds on d431638c. It has not been compiled or run.

- **The changed rule.** `stranded_step` now also holds a `Stranded` that arrives after the join completed but less than `STRANDED_AFTER_JOIN` after it.
  - It stays held until completion + `STRANDED_AFTER_JOIN`. It is sent then unless a leg came up meanwhile.
  - Only a `Stranded` later than that goes out at once.
- **The wait task.** It is decided by a new pure function, `stranded_wait(&mut StrandedState, now) -> Option<Duration>`.
  - It answers a duration only when a stranded is held, the join is complete, and no task is running (new field `ticking`).
  - The duration is the time left until completion + 5 s.
  - `Tick` clears `ticking`.
  - `stranded_input` calls `stranded_wait` after every input, so there is at most one task per join at a time. A task is started again with the time left if one is needed and the last has ended. The deadline is fixed per join (completion + 5 s), so a task already running covers any stranded held after it started.
- **Log wording.**
  - `call stranded held (not let in yet, or let in less than 5 s ago)`
  - `call stranded held sent (no leg 5 s after the let-in)`
- **Module doc.** `stranded` is "no link to anyone else in the call for 5 s, and never earlier than 5 s after this node was let into the call".
- **New unit test `a_stranded_soon_after_the_let_in_is_held_to_five_seconds_after_it`:**
  - let in at 4.5 s, `Stranded` at 5.0 s, leg at 5.2 s: nothing on the socket;
  - the same with no leg: one `stranded` at 9.5 s (completion + 5 s), once;
  - `Stranded` 6 s after the let-in: out at once, with no wait;
  - one held before completion: the wait is the full 5 s from completion;
  - a second `stranded_wait` while a task is running answers `None`.
  - The round-2 tests still hold as written: their post-completion `Stranded` comes exactly 5 s after completion.
- **Not verified:** compilation. `Option::is_none_or` is already used in `src/call_ring.rs`.
