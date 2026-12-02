# Server 0.6 rev 21: the fold's adapter router (#917), memory reads (#916), host load sampling

Branch `feat/0.6-v62-47`, pins unchanged (edge v47.0.0 `ad0b2103`, persist v62.0.2 `54d0c9ab`,
Verify v23.9.0 `5deb3b44`). Each item: what 0.5 did, what 0.6 does now, the test. §6 is the
test table, §7 the wheel and binary.

## 1. The Python adapter router for agent 3.0's fold (CIRISServer#917) — done

The contract on the issue (agent `node_fold.py`, `brain_adapter.py`), restored from 0.5's
`py_adapter` + `serve_with_python_adapter` + `shutdown_node`:

- `ciris_server.serve_with_python_adapter(adapter, home=None, key_id=None, worker_threads=None,
  *, listen=None, bootstrap=None)`: positional as 0.5, blocks until the node stops, releases the
  GIL, runs on its own OS thread when the caller carries a tokio context, and turns a panic into
  `RuntimeError` (never a `PanicException` the fold's `except Exception` misses). `listen` /
  `bootstrap` are the serve flags `--listen` / `--bootstrap` (keyword only; the agent passes
  neither). `key_id` defaults to the key the home holds (`home_key_id`, 0.6's rule).
- `ciris_server.shutdown_node(timeout_secs=30.0) -> bool`: the existing
  `node_control::shutdown_node_blocking`; `True` once the read-API port is bindable.
- `src/py_adapter.rs`: 0.5's `PyAdapter` (duck-typed `adapter_type`, `enabled`,
  `proxy_routes() -> [{prefix, upstream}]`, `start()`, `stop()`), one catch-all reverse proxy per
  prefix (`crate::proxy`: `/v1/X` and `/v1/X/{*rest}`, all methods, path verbatim, query, headers
  minus `Host`, body; the upstream's status, headers minus hop-by-hop/`Date`/`Server`, body).
  `start()` runs after the Engine is composed.
- **One Engine.** `compose` serves on the process's open `ciris_server.Engine` (persist's
  `ffi::pyo3::current_rust_engine()`) when there is one (0.5's #221 reuse, which 0.6 rev 1 had
  hard-coded off): the agent opens the Engine first, then folds, and node and brain share one pool.
  With no Engine open the node builds its own, as the binary does. **Persist ask**: there is no way
  to install a Rust-built Engine as the Python process singleton, so a brain that constructs
  `ciris_server.Engine(...)` only inside `start()` gets a second Engine on the same store. The
  agent's real path (Engine first) is not affected.
- **Collisions are a named boot error.** `matchit` 0.8 lets a static route sit beside a
  catch-all and prefers the static one, so a node route under a brain prefix would answer instead
  of the brain with no panic. `build.rs` now lists every route `src/` mounts (the same scrape as
  `every_route_answers`, test modules left out) into `brain_fold::NODE_ROUTES`;
  `serve_with_adapter` checks `Adapter::proxy_prefixes()` against it before anything is opened
  and refuses with every collision named (`brain fold refused (CIRISServer#917): … /v1/self: the
  node serves /v1/self/identity itself`). `/`, `/v1` and `/v1/memory` are never accepted as
  prefixes.
- **Found and moved**: `GET /v1/telemetry/logs` (the node's log tail) sat under the brain's
  `/v1/telemetry`; it is now **`GET /v1/node/telemetry/logs`** beside rev 20's OTLP export. The
  agent serves its own `/v1/telemetry/logs`. The client's node Logs screen must read the new path
  (client change); `harness/native/scenarios.py` updated.
- The 14 brain prefixes (`/v1/agent`, `/v1/interact`, `/v1/audit`, `/v1/telemetry`, `/v1/tools`,
  `/v1/wa`, `/v1/tickets`, `/v1/transparency`, `/v1/scheduler`, `/v1/emergency`, `/v1/dsar`,
  `/v1/partnership`, `/v1/billing`, `/v1/connectors`) are `brain_fold::BRAIN_PREFIXES`; a unit
  test asserts no node route sits under any of them.
- `/v1/memory` is split by method (§2): `GET` native, `POST`/`PUT`/`PATCH`/`DELETE` proxied to
  `Adapter::brain_upstream()` (the `/v1/agent` upstream).

## 2. Memory reads on the server (CIRISServer#916) — done, no 501 needed

`src/memory_api.rs`, operator-gated (loopback or owner session) as in 0.5. The v62 equivalents
are 0.5's calls unchanged: `ciris_persist::graph::GraphService::{count_nodes,
count_nodes_by_type, query_nodes, get_node, get_edges_for_node}`, on
`graph::sqlite::SqliteGraphBackend` over the Engine's SQLite connection, or on the Engine's
`store::PostgresBackend` (which implements `GraphService`; 0.5 answered 503 on postgres). Every
v62 read takes a scope (AV-47); an unscoped read fans out over local, identity, environment and
community.

| route | answer |
|---|---|
| `GET /v1/memory/stats` | `{data: {total_nodes, nodes_by_type, nodes_by_scope, recent_nodes_24h, oldest_node_date, newest_node_date}}` |
| `GET /v1/memory/timeline?hours&scope&type&include_edges&include_metrics` | `{data: {memories, edges, start_time, end_time, total, buckets: null}}`, newest first; `include_metrics=false` drops `tsdb_data` |
| `GET /v1/memory/{node_id}` | `{data: GraphNode}` from the first scope that holds it; else 404 `memory.node_not_found` |
| `GET /v1/memory/{node_id}/edges` | `{data: [GraphEdge]}`, both directions, every scope |
| `GET /v1/memory/{a}/{*rest}` | a slashed id (`agent/identity`), `…/edges` of one, or `recall/<id>` (the agent's recall path) |
| `GET /v1/memory/visualize/graph` | the agent's rendered picture: proxied to the brain; with none, 501 `memory.visualize_not_on_node` |
| `POST /v1/memory/query` | with a brain: proxied; with none: the 0.5 read natively |
| `POST`/`PUT`/`PATCH`/`DELETE` (`/store`, `/{node_id}`, …) | with a brain: proxied; with none: 501 `memory.write_not_on_node` |

No writes on the server. **Persist finding** (not blocking): v62.0.2's SQLite
`attributes_contains` compiles a top-level pair to `json_extract(attributes, '$.k') = json(?)`,
which never equals a JSON string value (`json('"x"')` is the text `"x"` with quotes), so
`{"content": "bananas"}` matched nothing. The node's query text match is a case-insensitive
substring of `attributes.content` done in Rust over the newest 500 per scope. Ask for persist:
compare with `json_extract(?)` (or `->>`) so string values match.

## 3. Host load sampling — done (feeds the fake sink; edge 47.0.1 binds the real one)

`src/capacity_monitor.rs`, 0.5's sampler ported: its own OS thread, once a second from `/proc`
(process CPU over usable cores, the hottest thread, RSS over the cgroup/machine limit), smoothed
over 5 samples, worst resource wins, a level entered at once and left after 30 s below it, idle
while backgrounded, `CIRIS_CAPACITY_MONITOR=0` turns it off, `CIRIS_TEST_LOAD_PRESSURE` pins it
under `test-anchor`. Its `LoadPressure` is rev 20's `edge_hooks::LoadPressure`; each sample goes
to `edge_hooks::report_pressure`, which holds the verdict (`GET /v1/node/state` lifecycle block)
and feeds the registered `PressureSink`. A change logs `CAPACITY <was> → <now> — cause=…
bound=<sink registered>`. Started by compose once the mesh is up. On edge 47.0.0 no sink is bound
(`EDGE-47.0.1`); uncommenting rev 20's `MeshPressure` block binds `set_load_pressure` with no
change here.

## 4. Smaller

- `Adapter::proxy_prefixes()` (default none) on the public adapter seam; `ciris_server::
  set_listen_override` / `set_bootstrap_override` re-exported for in-process tests.
- `proxy::reverse_proxy_writes(paths, upstream)` for a prefix split by method.
- `add_device.rs`: four `NodeOwner::refused(id, "<detail>")` sites carried their detail as a bare
  literal right after the id, which the localization guard reads as the id's English
  (`server-id-single-valued` failed: `add_device.no_transport` and `add_device.node_owner_refused`
  each had several "texts"). The details are `String::from(…)` now; the guard's error is gone.

## 5. Localization

`localization_gate::server_emitted_message_id_coverage_does_not_regress`: 111 → **123**. Measured
against the installed client bundle (ciris-client-locale 0.5.243), the rev 19 tree measures 113,
rev 20's head 116, this rev 123 (the two scrapers agree id for id). New ids, English beside each,
for the client's en.json:

| id | English |
|---|---|
| `add_device.owner_binding_unavailable` (rev 20) | Your other device couldn't sign this device's ownership. The device is added; open its settings to claim it. |
| `add_device.node_owned_by_another` (rev 20) | This device already belongs to someone else, so it was added to you without changing who owns it. |
| `add_device.node_owner_refused` (rev 20) | This device was added, but it couldn't record you as its owner. |
| `call.end.backgrounded` (rev 20; not scraped as an emitted id, a call end reason) | The call ended on this device because the app went to the background. |
| `memory.no_graph_backend` | This node's store has no memory graph to read. |
| `memory.graph_unreadable` | The memory graph could not be read. |
| `memory.node_not_found` | No memory with this id is on this node. |
| `memory.unknown_scope` | Unknown memory scope (use local, identity, environment or community). |
| `memory.query_malformed` | The memory query could not be read. |
| `memory.write_not_on_node` | Memories are written by the agent, and no agent is running on this node. |
| `memory.visualize_not_on_node` | The memory graph picture is drawn by the agent, and no agent is running on this node. |

`localization_bundles_pass_the_guard` (`--strict`) stays red on the **warning** half:
119 emitted ids have no en.json entry in the 0.5.243 client bundle (it was 112 at rev 20's head;
the whole 0.6 id set waits on the client bundle). Its **error** half (`server-id-single-valued`)
was red at rev 20's head and is green now (§4).

## 6. Tests

All on this tree (debug test build, then each binary by name through the build scheduler).

| run | tests | result |
|---|---|---|
| `cargo test --lib` | 383 (new: `brain_fold` 2, `capacity_monitor` 5 incl. `the_monitor_feeds_its_held_verdict_to_the_sink` with a fake `PressureSink`; `edge_hooks` takes a shared test lock) | see §6a |
| `brain_fold_rev21` (new) | `a_folded_brain_answers_its_prefixes_and_the_node_answers_its_own`: the real `serve_with_adapter` on a fresh home with a stub brain on a free port behind the 14 prefixes; proxied `GET` (path, query, `x-test`, bearer) and `POST` (body) round-trip, the brain's 201 and `x-brain` header come back, `DELETE` reaches the brain on all 14 prefixes; `/v1/health`, `/v1/self/identity` (node key id), `GET /v1/memory/stats` and `GET /v1/node/telemetry/logs` answer from the node and reach no brain; `POST /v1/memory/store` and `DELETE /v1/memory/m1` reach the brain; `shutdown_node_blocking` → `true`, `stop()` once, the serve returns `Ok`, the port binds. `a_prefix_over_a_node_route_is_a_named_boot_error` (`/v1/self` → refused, every `/v1/self/*` route named, `start()` never ran). `memory_reads_serve_the_graph_and_writes_are_the_brains` (5 nodes, 1 edge seeded on a real v62 Engine: stats, timeline with edges and no metrics, a node, edges, a slashed id, recall, native query by type and by text, 404/400/501 named refusals, stranger 401, owner session 200 from a remote address; with a brain: `POST`/`DELETE` and the renderer reach it, `GET` stays) | see §6a |
| `localization_gate` | ratchet 123 | see §6a |
| `every_route_answers` (fresh + claimed) | the new memory GET routes and the moved logs path in the sweep | see §6a |
| Python smoke (release wheel, fresh venv, `python -I`) | + `_fold_smoke`: a child process (no Engine open) runs `serve_with_python_adapter(adapter, home, None, listen=…, bootstrap=[])` on a daemon thread with a stub brain (`http.server` on a free port, 14 prefixes); proxied `GET` and `POST` round-trip (201, `x-brain`, query, `x-test`, body); `/v1/self/identity` and `GET /v1/memory/stats` from the node; `POST`/`DELETE /v1/memory/*` to the brain; `shutdown_node(30)` → `True`, the serve thread ends, `stop()` once | see §7 |

### 6a. Results

| run | result |
|---|---|
| `cargo test --lib` | **383 pass** (rev 20: 376) |
| `brain_fold_rev21` | **3/3 pass** (the fold boots in ~1 s; shutdown frees the port) |
| `localization_gate` | ratchet **pass** at 123; 8/9 — `localization_bundles_pass_the_guard` (`--strict`) red on its coverage warning only (119 ids not in the 0.5.243 client bundle; 112 at rev 20's head, red there too, then also on `server-id-single-valued`, now green) |
| `every_route_answers` (fresh + claimed) | **2/2 pass**, 191 routes / 218 calls each (rev 20: 187 / 214: the four memory GET paths), **0 backstop answers** |
| `server_only_rev20` | **4/4 pass** |
| `add_device_v62` | **6/6 pass** (136 s; the four detail strings of §4) |
| Python smoke | **SMOKE OK**, `FOLD OK` (node up 1.0 s, `start()` x1, proxied GET/POST, node-native identity and memory stats, memory writes to the brain, `shutdown_node` → `True` in 0.1 s, serve thread ended, `stop()` x1) |

## 7. Wheel and binary

Built from `755a56df` (the code of this rev; the next commit adds only this FSD's results)
through the build scheduler: the binary `cargo build --release --offline --bin ciris-server`
(577 s, memory peak 6.08 GB), then the wheel `maturin build --release --strip --offline
--auditwheel skip -i python3` (883 s, peak 7.62 GB). Each replaced rev 20's copy at the same path;
checksums also in `/tmp/claude-1000/ciris06-wheel/SHA256SUMS.rev21`.

| | path | sha256 | size |
|---|---|---|---|
| release wheel | `/tmp/claude-1000/ciris06-wheel/ciris_server-0.5.255-cp310-abi3-linux_x86_64.whl` | `8cea779568339bfe6ea6faa7e99dcde1f47dabcc490c5d95a578ffac3b77075f` | 33,587,795 |
| release binary | `/tmp/claude-1000/ciris06-wheel/bin/ciris-server` | `43281787947319ced1c28253ed6e0f5969103fed5b6a6db5b2c2077a7869f2b5` | 74,825,128 |

Wheel smoke: `tests/python_module_smoke.py` in a fresh venv under `python -I`, **SMOKE OK** with
`FOLD OK` (`smoke_rel_module_rev21.txt` beside the wheel). Binary by hand on a fresh home
(`smoke_rel_binary_rev21.txt`): `--version` names persist 62.0.2 (54d0c9ab), edge 47.0.0
(ad0b2103), verify 23.9.0 (5deb3b44); `/health` in 2 s; `GET /v1/self/identity` names the node;
`GET /v1/memory/stats` 200 (empty graph); `POST /v1/memory/store` 501
`memory.write_not_on_node`; `GET /v1/node/telemetry/logs` 200, the old `/v1/telemetry/logs` 404;
SIGTERM stops it (`node stopped`). The version string is still 0.5.255 (no bump).

## 8. Left, and on whom

- **Edge 47.0.1**: `MeshHandle::suspend/resume/set_load_pressure`; then uncomment rev 20's
  `EDGE-47.0.1` block in `src/edge_hooks.rs` and the capacity monitor drives edge's ladder.
- **Persist**: install a Rust-built Engine as the Python process singleton (§1, only for a brain
  that opens its Engine inside `start()`); the SQLite `attributes_contains` string match (§2);
  rev 20's `location_proof` producer.
- **Client**: the node Logs screen reads `/v1/node/telemetry/logs`; the ids of §5 (and the 112
  earlier 0.6 ids the bundle lacks).
- **Agent**: nothing new; the contract on #917 is served as written. `GET /v1/memory/recall/*`
  and slashed-id reads are now the node's (they are reads); `visualize/graph` still goes to the
  brain.
