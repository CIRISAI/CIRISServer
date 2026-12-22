# 0.7.7 package "ops": report

Nothing was compiled or run (RULES.md).

## 1. Per issue

- **#1085: DONE (server part).**
  - (a) `MeshRuntime::shutdown` is one bound. Edge gets `SHUTDOWN_DEADLINE` minus `LAYER_SHUTDOWN_SHARE` (1 s); the Reticulum layer gets what is left; the whole step is held to `SHUTDOWN_DEADLINE` (5 s). When edge used its whole share, a WARN line says a task of edge's did not end when told and was aborted. "mesh stopped" logs `took_ms`, `edge_ms`, `deadline_ms`.
  - (b) Worst case before this change: drain 5 s + 0.5 s cut, then mesh up to 10 s, then 7 other steps at up to 10 s each (`STOP_STEP_BUDGET`). The total was unbounded, and "node stopped took_ms" timed only the steps after the mesh. Now:
    - `STOP_BUDGET` = 25 s, timed from the stop signal;
    - each `stop_step` gets the smaller of `STOP_STEP_BUDGET` and what is left of the 25 s;
    - "node stopped" logs the total `took_ms` from the signal, plus `budget_ms`;
    - the read API drain keeps its own bound (5 s, + 0.5 s to cut, + abort).
  - (c) README section "Stopping: give the node 30 seconds or more" (Docker `--stop-timeout` / `stop_grace_period`, systemd `TimeoutStopSec`). The repo has no compose file. The only systemd unit is in `installers/desktop/linux/install.sh`; it now sets `TimeoutStopSec=90` (systemd's own default; 30 would have lowered it).
  - (d) Tests written. Remains (Edge): the task that does not end when told. The under-1 s test is `#[ignore]` until the server pins an edge with that fix.
- **#1084: DONE.** The 300 s timer no longer re-opens the pen.
  - Decision from the code: every change of whose pen it is already arrives as an event. Claim (`claim_remote.rs:1868`), first sign-in (`auth/bootstrap.rs:1341`) and add-device (`add_device.rs:1014`, `:1948`) all call `poke()`. A device whose release lands wipes itself and restarts (`device_release.rs`).
  - What remains for `PEN_REFRESH` (comment says why): after a refused pass, a pen held at least 300 s is dropped and opened again. This catches a pen that went stale in a way no event names, without sending every refused pass to the key store.
  - Every re-open logs "room mail loop: the owner's pen opened again" with `person`, `took_ms`, `reason` (poked / a pass was refused). The first open also logs `took_ms`.
- **#1083: DONE.**
  - `limit` is read. Each scope is read only up to the smaller of `limit` and 1,000; persist reads newest first (`sqlite.rs:874`). The merged rows are sorted, then cut to `limit`, which sets `truncated: true`. Edges are kept only between rows that are returned.
  - The per-scope cap of 1,000 and its `truncated` are kept. `scope` still defaults to all four. A `limit` below 1 is treated as 1.
  - Not done: a count of the rows that were cut. That waits on agreement with CIRISClient#627. The app does not send `limit` today; it trims on its side (`CIRISApiClient.kt:14275`, `getGraphData`).
- **#1087: DONE.** When the caller presented `Authorization`, `folded_health` passes it on the agent health read. A caller with none keeps today's read. The 3 s bound and the escalate-only fold are unchanged. The header is never logged.
- **#1044: PARTLY.**
  - **Read API: done.** On a wildcard address it binds `[::]`, then `0.0.0.0` on the same port:
    - "in use" means the IPv6 socket already takes IPv4 (one dual-stack socket);
    - a success means two sockets, served together (the Windows case);
    - if IPv6 cannot be bound, it falls back to IPv4 only with one WARN line;
    - a specific address is bound as configured.
    - Peer addresses are made canonical at accept, so `::ffff:127.0.0.1` reads `127.0.0.1` for the loopback guard and the limiter.
    - The recorded address (node_control, serve marker) is unchanged.
  - **Mesh listener: not done, Edge's.** Edge turns each `listen` entry into a `TcpServer` (edge `src/mesh/rns.rs:409`). leviculum binds it with a plain `std::net::TcpListener::bind` (leviculum-std `interfaces/tcp.rs:538`). There is no setting for whether an IPv6 socket also takes IPv4, and no way to hand in a pre-bound listener. Passing both `0.0.0.0` and `[::]` would fail with "address in use" on Linux.
  - The 0.7.5 "helper is always an IPv4 address" fix is untouched.
  - The harness scenario the issue asks for (an IPv6 and an IPv4 peer) is not written; it needs the mesh part.
- **#1055: DONE.** `gateway_err` is replaced. Every 502 is now JSON `{error, reason_id}` built with `crate::auth::refusal::refuse`:
  - `proxy.agent_not_answering`: the agent could not be reached, and a WebSocket upgrade the agent did not take;
  - `proxy.agent_answer_not_passed`: the agent answered but the node could not pass the answer on.

  The body carries no address, URL or client error; the full cause stays in the node's WARN log. The plain-text 404 for a bounced request is unchanged (out of scope).

## 2. Files changed

- `src/mesh_runtime.rs`: `shutdown` held to one bound; new `LAYER_SHUTDOWN_SHARE`; doc of `SHUTDOWN_DEADLINE`; log lines.
- `src/compose.rs`:
  - `STOP_BUDGET`;
  - `stop_step` takes `stop_by` (9 call sites, all in the teardown);
  - the stop is timed from the signal and "node stopped" logs the total;
  - `ReadApi::bind` uses `read_listener` and logs the families bound.
- `src/read_listener.rs` (new): the dual-stack listener (`bind`, `bind_with_v6`, `Families`, `canonical`, the `axum::serve::Listener` impl) and its unit tests.
- `src/lib.rs`: `pub mod read_listener;`
- `src/room_mail.rs`: timer re-open removed; `pen_reopens`; re-open log line with `took_ms` and reason; re-open after a refused pass; unit test.
- `src/memory_api.rs`: `limit` in `TimelineParams` and `get_timeline`; doc of `truncated`.
- `src/health.rs`: `folded_health` takes `HeaderMap` and passes `Authorization` on.
- `src/proxy.rs`: `gateway_err` replaced by `agent_not_answering` and `agent_answer_not_passed`; unit test.
- `README.md`: the stopping section.
- `installers/desktop/linux/install.sh`: `TimeoutStopSec=90` in the unit.
- `tests/folded_health.rs`: one test added.
- `tests/memory_timeline.rs`: one test added.
- `tests/mesh_stop_is_bounded.rs` (new test binary): it needs `rooms_support` to start a mesh, which the existing stop tests do not use.

## 3. Tests written

- `proxy::tests::an_unreachable_agent_answers_a_refusal_without_its_address`: with a dead agent port, the answer is 502, `application/json`, `reason_id` = `proxy.agent_not_answering`, a non-empty `error`, and the body holds neither the agent's address, nor `127.0.0.1`, nor `/v1/scheduler`, nor "upstream".
- `folded_health::the_callers_session_reaches_the_agents_health`: a fake agent words its warning by the `Authorization` it receives. With `Bearer alice-session`, the folded `agent.no_llm_provider` carries the owner's sentence; without a session, the general sentence.
- `memory_timeline::the_timeline_returns_at_most_limit_rows_newest_first`, with 30 local and 20 environment rows interleaved in time:
  - no limit or scope: 50 rows, `truncated` false;
  - `limit=1000`: 50 rows, `truncated` false;
  - `limit=10`: the ten newest from both scopes, newest first, `truncated` true, `total` 10;
  - `scope=environment&limit=5`: 5 environment rows, `truncated` true.
- `room_mail::tests::a_held_pen_is_reopened_only_after_a_refused_pass`: no re-open on time alone (up to a day); a refusal at 60 s does not re-open; a refusal at 300 s or later does.
- `mesh_stop_is_bounded::an_idle_nodes_mesh_stops_within_the_deadline`: an idle node's mesh stop takes at most `SHUTDOWN_DEADLINE` + 0.5 s.
- `mesh_stop_is_bounded::a_short_deadline_bounds_the_whole_mesh_step`: with a 1.5 s deadline, at most 2.0 s.
- `mesh_stop_is_bounded::an_idle_nodes_mesh_stops_in_under_a_second`: `#[ignore]`, waits on edge; under 1 s.
- `read_listener::tests::a_wildcard_address_listens_on_both_families`: `0.0.0.0:0` keeps the configured IP and binds an IPv6 socket (dual or two sockets). A request from `127.0.0.1` is seen as `127.0.0.1` (canonical), one from `[::1]` as `::1`. On a host with no IPv6 it prints the fallback and checks IPv4 only.
- `read_listener::tests::a_host_without_ipv6_falls_back_to_ipv4`: an IPv6 bind error is handed in; the result is `Families::Ipv4Only` carrying the cause, only IPv4 is bound, and it serves `127.0.0.1`.
- `read_listener::tests::a_specific_address_is_bound_as_it_is`: `127.0.0.1:0` binds one socket (`AsConfigured`).
- `read_listener::tests::a_mapped_ipv4_peer_reads_as_ipv4`: `canonical` unmaps `::ffff:192.0.2.7` and leaves a true IPv6 address alone.

## 4. New reason ids, routes, feature words, settings

- New reason ids (each owes the localization check):
  - `proxy.agent_not_answering`: "The AI assistant on this device isn't answering right now."
  - `proxy.agent_answer_not_passed`: "The AI assistant answered, but this device couldn't pass the answer on."
- Changed routes:
  - `GET /v1/memory/timeline` (same callers) now takes `limit`; `truncated` also means "cut by `limit`".
  - Every route the node passes to its agent (prefix proxy and fallback) now answers 502 as JSON `{error, reason_id}`.
  - `GET /v1/system/health` (public) passes the caller's `Authorization` to the agent; the answer shape is unchanged.
- Feature words: none.
- Settings: none. New public constants: `compose::STOP_BUDGET` (25 s) and `mesh_runtime::LAYER_SHUTDOWN_SHARE` (1 s).

## 5. Substrate calls added

None. Read to decide:

- edge v47.6.3 `MeshHandle::shutdown`: `src/mesh/node.rs:7989` (drain until the deadline, abort, then a blocking `write_if_due`).
- edge `RnsConfig::listen` → `InterfaceConfig::TcpServer`: `src/mesh/rns.rs:129`, `:409`.
- leviculum (tag v0.34.0+ciris.7, checkout `3f682c2`) `spawn_tcp_server`: `leviculum-std/src/interfaces/tcp.rs:538`.
- persist v63.3.0 `query_nodes_from` sorts `updated_at DESC`: `src/graph/sqlite.rs:874`.
- axum 0.8.9 `Connected` for `TapIo<L>`: `extract/connect_info.rs:96`; `Listener` trait: `serve/listener.rs:9`.

## 6. Edits outside my own area

- `src/lib.rs`: one line, `pub mod read_listener;` (with a doc line).
- `src/compose.rs`: only the teardown sequence, `stop_step` and the constants beside `STOP_STEP_BUDGET`, and `ReadApi::bind` (the listener).
- `installers/desktop/linux/install.sh`: the unit's stop timeout (#1085 (c)).
- No Cargo.toml or workflow edits.

## 7. Not verified

- **Compile:**
  - The `axum::serve::Listener` impl uses `async fn accept` with `tokio::select!`; I assumed its future is `Send`.
  - The `.tap_io(|_: &mut TcpStream| {})` wrapper exists only so `ConnectInfo<SocketAddr>` resolves for a listener of our own.
  - I assumed `with_graceful_shutdown(...).await` accepts a generic listener in axum 0.8.9 (read in its source).
  - `IpAddr::to_canonical` (Rust 1.75+; toolchain is 1.97).
- **Host behaviour:**
  - A host with IPv6 disabled refuses the `[::]` bind; the test hands that error in rather than producing it.
  - Rust std sets `SO_REUSEADDR` on Unix binds.
  - If another process holds `0.0.0.0:<port>` while our IPv6 socket is IPv6-only, the node serves IPv6 alone and reads it as dual-stack. I judged this rare.
- **Tests:**
  - `rooms_support::node` working for three tests in parallel in the new binary.
  - The 0.5 s margins in `mesh_stop_is_bounded`.
  - The `[::1]` request working on CI runners.
  - The environment scope accepting unsigned rows in the timeline test (I found no check against it in the sqlite upsert).
- **Behaviour changes:**
  - Read APIs on a wildcard address now take IPv6. The issue itself says nothing on a host should change before its harness scenario passes; the task asked for the read API part.
  - A stop past 25 s now leaves its remaining steps behind, each logged at ERROR by name.
  - Edge now gets 4 s rather than 5 s before its tasks are aborted.
- **Small leftovers:**
  - The doc comment on `close()` at `src/python.rs:672` still says "tasks get 5 s" (now 4 s); not my file, not changed.
  - #1044's suggestion to make the trusted-proxy set explicit (`src/caller_address.rs`) is not done.

## 8. Questions

- #1083: should the answer also say how many rows were cut? This waits on agreement with CIRISClient#627.
- #1084: the issue links this to the owner's pending decision on keeping the owner's and the room voices' signers open for the session. I kept one re-open path, after a refused pass and at most every 300 s. Keep it, or wait on that decision?
- #1085: the 25 s whole-stop budget and the 1 s layer share are my choices; please confirm them.
- #1044: the mesh half needs an Edge issue: a way to set whether a TCP server's IPv6 socket also takes IPv4 (or to hand edge a listener the node has already bound), then the harness scenario with one IPv6 and one IPv4 peer.
