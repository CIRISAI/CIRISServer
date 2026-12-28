# Server 0.6 rev 20: the server-only regressions (CIRISServer#912) and two add-device gaps

Branch `feat/0.6-v62-47`, pins unchanged (edge v47.0.0 `ad0b2103`, persist v62.0.2 `54d0c9ab`,
Verify v23.9.0 `5deb3b44`). Eric ruled every regression from 0.5's deleted modules in scope for
0.6.0; this rev does the server-only ones (#912) and the two add-device gaps rev 19 §6 left.
Each item: what 0.5 did, what 0.6 does now, the test. §10 is the test table, §11 the wheel.

## 1. Backgrounding (`edge_hooks`, `node_lifecycle`) — server side done; edge verbs wait on EDGE-47.0.1

0.5: `enter_background` left live calls as `backgrounded`, paused every loop at its next tick,
then `Edge::suspend(deadline)`; `enter_foreground` called `Edge::resume` first.
`capacity_monitor` fed `Edge::set_load_pressure`.

Edge v47.0.0's `MeshHandle` has no `suspend`, `resume` or `set_load_pressure`
(`transport::lifecycle::SuspendReport` is still in the crate, but no mesh verb returns one;
`load_ladder::SharedLadder` is not reachable from the mesh). `RnsLink::shutdown` stops the
Reticulum node with no restart. Eric put the three verbs into edge 47.0.1. A mesh stop/restart is
not used as a stand-in: rooms, calls and add-device all hold the running `MeshRuntime`.

Done:
- `src/edge_hooks.rs` (new): `LoadPressure {Normal, Warning, Critical}`, the `PressureSink` trait,
  `set_sink` / `clear_sink` / `report_pressure` / `current`, and `register_mesh(mesh)`, which
  compose calls once the mesh starts. **Binding point `EDGE-47.0.1`**: on 47.0.0 it binds nothing
  and logs why; the commented block at the end of the file is the 47.0.1 binding (`MeshSleep`
  over `MeshHandle::suspend(Duration) -> bool` / `resume()`, `MeshPressure` over
  `MeshHandle::set_load_pressure(ciris_edge::load_ladder::LoadPressure) -> ServiceTier`, through
  the now-public sync `MeshRuntime::with_handle`), a few lines to uncomment.
- `node_lifecycle::TransportSleep` unchanged (`suspend(deadline) -> bool`, `resume()`);
  `BackgroundReport` gains `transport` (`suspended | not_quiescent | none_registered`) and
  `calls_left`; `clear_transport()`, `transport_registered()`.
- `enter_background` first leaves this device's live calls as `backgrounded`
  (`call_routes::leave_all_backgrounded_blocking`, edge 47's `CallWire::leave_call(true)`).
- Python: `enter_background(deadline_secs=5.0) -> dict`, `enter_foreground()`,
  `lifecycle_phase()` (0.5 had the first two).

Not ported: 0.5's `capacity_monitor` (the /proc sampler that produced the verdict). The sink
takes a verdict from any caller (`edge_hooks::report_pressure`); nothing samples the host yet.

## 2. `X-CIRIS-Delegation` (`delegation_transparency`) — done

`src/delegation_transparency.rs` restored unchanged from 0.5; compose layers it on the read API's
merged router beside `http_log`, so every response under a `dgrant:` bearer, success or error,
carries the grant's `GrantCharacteristics` as compact JSON. The doc at `session.rs`
(`characteristics_for_token`) now links the layer.

## 3. Python logging sink (`py_log_sink`) — done

`src/py_log_sink.rs` restored from 0.5 (bounded queue, one drain thread under the GIL, records on
`ciris_node.<crate>`, drops counted). The module registers `PYTHON_SINK` at import (`_native`
init), so `init_tracing(python_logging=True)` replaces the dated file with the host's `logging`.
The standalone binary never references it.

## 4. Call telemetry (`telemetry_otlp`) — done, at a new path

**Moved**: `GET /v1/node/telemetry/otlp/metrics` (was `/v1/telemetry/otlp/metrics` in 0.5).
Agent 3.0 folds into the node and proxies every path under `/v1/telemetry` to its brain
(CIRISServer#917); a node-native route there would collide. The client's call "?" panel must read
the new path (client change).

0.5 rendered the legacy `Edge`'s `EdgeMetricsBundle` through `TELEMETRY_CATALOGUE`; edge 47's mesh
does not feed that registry. The export renders what edge 47 reports, under scope `ciris-edge`:
`ciris.edge.mesh.events` (`metrics_snapshot` by token and scope kind; no peer named),
`ciris.edge.call.wire` (`CallWire::counts`), `ciris.edge.call.live` (the running call's
`call_counters`), `ciris.edge.layer` (`RnsLink::counters`). The server's `ciris.server.*` series
(`workload`) render as in 0.5. Operator-gated; `?attr=k:v` filters. Edge 47 has no per-leg
call series (`call_legs`: path, RTT, bitrate, loss, jitter) on the mesh: **edge** would need to
expose them on `CallWire` for the panel's per-leg rows.

## 5. `GET /v1/node/state` (`operator_surface`) — done, over 0.6's planes

`src/operator_surface.rs` (new, ~130 lines; 0.5's was 3,984 over persist v39 / legacy-edge
signals that do not exist in 0.6). Operator-gated (loopback host or owner session). Blocks:
`node` (key id, version, health `node` block), `owner` (owner reading), `mesh` (started,
destination, links, attributed peers, counter totals), `rooms` (the owner's room count), `disk`
(home free/total, `fs2`), `lifecycle` (phase, loops in a pass, transport sleep bound, load
verdict, sink bound). A failed read is `{"unreadable": "<why>"}`, never 0. Not carried yet:
0.5's trust-root drill freshness, key standing, quarantine, consent SLA, withhold ledger, store
row counts. The `CapabilityVerb::ReadNodeState` delegation verb is not wired to this route
(owner session or loopback only).

## 6. Agent-compat federation surface — not restored; the agent's probe verified (pending the client's answer)

The agent says it never reads `/v1/federation/identity`, `/metrics` or the SSE heartbeat; it reads
`GET /v1/self/identity` and `GET /v1/health` (CIRISAgent `node_fold.py`: before reusing a node on
:4243 it fetches both and requires its node key id in the text), plus the `/v1/federation` prefix.
So this rev does not restore the three routes. **Found and fixed**: `GET /v1/self/identity`
answered 405 on 0.6 (only `POST` was mounted); it now answers `{key_id, node}` from the same
`node_identity::wire_json` block `/v1/health` serves. Pending the client's answer on whether the
KMP client still reads the 0.5 federation routes.

## 7. Low-impact modules

| module | status |
|---|---|
| `radio` | **done**: `src/radio.rs` maps `net.radio.*` (`ResolvedConfig`) to edge 47's `InterfaceConfig::RNode` (leviculum's RNode interface); `MeshStart::interfaces` carries it into `RnsConfig::interfaces`. 0.5's own serial KISS driver is not needed. Not run against hardware. |
| `sign_object` | **done**: `src/sign_object.rs` (manifest: sha256, length, label, signer, instant; canonical = members in key order, compact JSON) and Python `sign_object(path, label="")` / `verify_object(path, signature_json)` over the bound hybrid `ciris_server.sign` uses, checked against the signer's held `key:record`. Writes nothing to the graph. |
| `contact_trace` | **done**: `src/contact_trace.rs`, one `CONTACT <transition> owner=… contact=… …` line at target `ciris_server::contact_trace` on add, remove, request ignored, request unignored. 0.5's line also read the consent send set; persist 62 contacts are local dial hints with no send set. |
| `location` | **blocked on persist**: persist 62.0.2 has no write door for a location proof (`put_location_proof` is gone from `FederationDirectory`; only reads and `withdraw_location_proof` remain) and no producer for the v62 family `location_proof:{version}` (subject-only, members `cell_id`, `cell_resolution` ≤ 7, optional `attestation_evidence`; cited by a geographic roster under `refs.also.cites`). The server writes no row shape of its own. Needed: `ask::produce::location_proof(pen, cell_id, resolution, evidence)`; then `mint_location_proof(lat, lng, resolution=None)` is ~30 lines over `h3o` + that producer. |

## 8. Add-device gaps

**(a) The new device's node becomes the person's.** On confirm, A's join handler (which holds the
pen the owner confirmed with) also signs the owner binding of the verified sending node
(`ownership::build_signed_owner_binding`, persist's draft, `federation` scope, `infra:*`). After
B is seated it asks for it on `SEAT_KIND` (`op: "owner_binding"`; the statement alone fits the
answer budget, the person's `key:record` is already carried) and applies it
(`ownership::apply_signed_owner_binding`: B adds its own statement; B's owner reading must name
the person). B's progress carries `node_owner`: `bound | already_owned | owned_by_another |
refused`, with `node_owner_reason_id` + English. A node already owned by someone else is left
alone. 0.5 did this through `setup/root`; no claim PIN is involved here because the binding
travels inside the confirmed join.

**(b) The right code on a node that joins and hosts at once.** The pump now claims a shown code
for this node's own join only when the code's link goes to the owner's node it dialled
(`MeshHandle::peers()`: the link's destination equals the target's, or its attributed key is the
target node; `add_device::code_is_this_joins`). A link edge does not list yet is claimed only
while this node hosts no join.

## 9. Stale doc references

`lib.rs`: 24 orphaned doc blocks of deleted modules removed (admin ops, accord surface, commons,
compliance, equivocation, ingest, peering, capacity read, custody, final genesis, memory read,
mesh-config, mesh relay, capacity monitor, operator surface on `peer`, replication reconciler,
retention loop, trace-plane reader, withdraws arbitrage). One of them carried a stray
`#[cfg(any(target_os = …))]` from the deleted `radio` module that was gating **`pub mod
agent_deferral`** off Android, iOS and musl targets; it is gone. `compose.rs`: the mesh-relay,
invite-inbox, agent-compat federation, QA calls, receipt, operator surface, ingest, memory, C3
dispatch and periodic-reader comments replaced by one note of what is not mounted.
`health.rs`: the store-footprint note now names the real `GET /v1/node/state`.
`workload.rs`: names the moved OTLP path; `/v1/node/telemetry` routes to the telemetry group.
`federation_peers.rs`: the `federation_surface` reference names `operator_gate`.

## 10. Tests

All on this tree (debug test build, then each binary run by name through the build scheduler).

| run | tests | result |
|---|---|---|
| `cargo test --lib` | 376 (new: `edge_hooks` 1, `telemetry_otlp` 2, `sign_object` 3, `radio` 1, `contact_trace` 1, `add_device::a_code_is_this_joins_only_on_the_link_to_the_owners_node`) | **376 pass** (rev 19: 367) |
| `node_lifecycle` | +`with_no_transport_bound_a_background_says_so_and_foreground_resumes` (background → loops suspended, `transport: none_registered`, `calls_left: 0`; foreground → resumed); the fake-transport test now checks `transport: suspended / not_quiescent` | **4/4 pass** |
| `server_only_rev20` (new) | `a_dgrant_response_carries_its_delegation_and_an_owner_one_does_not` (200 and 403 both carry the header; owner session and no bearer carry none); `health_and_self_identity_name_the_node` (`/v1/health` `data.node.key_id` and `GET /v1/self/identity` `key_id` equal the node key); `node_state_reads_the_real_planes` (owner = the person, mesh started with its destination, rooms count, disk free > 0, phase foreground, no sleep bound; loopback 200, stranger 401, owner session 200); `otlp_serves_the_mesh_counters_to_the_operator_only` (`ciris.edge.mesh.events`, `ciris.edge.layer`; stranger 401; a non-matching filter drops every edge metric) | **4/4 pass** |
| `calls_two_node_v62::a_call_across_two_nodes_below_the_owner_gate` | +step 5b: during the live call A's export carries `ciris.edge.call.live` with a non-zero counter (`call_roster_resync`); `ciris.edge.call.wire` was empty on this call and so absent | **pass** |
| `add_device_v62` | the 4 of rev 19, the online test now also asserts B's own node is left with its own owner (`node_owner: owned_by_another`); +`a_confirm_also_makes_the_new_devices_node_the_persons` (unclaimed B → `node_owner: bound`, B's owner reading = A's person); +`a_node_joining_and_hosting_shows_its_own_joins_code` (A, B, C: B hosts C's held join and joins A in the same seconds; B shows A's digits and words, B's owner list holds C's code only) | **6/6 pass** (138 s) |
| `every_route_answers` (fresh + claimed) | 187 routes / 214 calls each (rev 19: 185 / 211: two new paths, `/v1/node/state` and `/v1/node/telemetry/otlp/metrics`, and a `GET` beside `POST /v1/self/identity`) | **2/2 pass, 0 backstop answers** |
| Python smoke (release wheel, fresh venv, `python -I`) | +python_logging child (17 records under `ciris_node.*` in the host's one log file, no `ciris-server.log*` written); `sign_object` (manifest with label); `verify_object` on changed bytes → `False`, malformed → `ValueError`, and on the smoke's bare Engine (no `key:record` of its own key is held, nothing booted the node) → `LookupError sign_object.signer_not_held`; `enter_background` → `{drained: True, transport: none_registered, calls_left: 0}`, `enter_foreground`, `lifecycle_phase` | **SMOKE OK** |

A positive `verify_object` → `True` is not shown end to end: the smoke's Engine holds no record of
its own key. The canonical bytes and the claim read-back are unit-tested; the hybrid check is the
same `hybrid_ok` `ciris_server.verify` uses.

The joining-and-hosting test raced the two codes (B's own join and C's join started in the same
second); the decision itself is pinned by the unit test, since the old rule (first code wins)
only fails when the hosted code arrives first. Not run this rev: `localization_gate` (the
ratchet may need +4 for §11's ids).

## 11. Localization

New ids with the server's English (for the client's en.json):

| id | English |
|---|---|
| `add_device.owner_binding_unavailable` | Your other device couldn't sign this device's ownership. The device is added; open its settings to claim it. |
| `add_device.node_owned_by_another` | This device already belongs to someone else, so it was added to you without changing who owns it. |
| `add_device.node_owner_refused` | This device was added, but it couldn't record you as its owner. |
| `call.end.backgrounded` | The call ended on this device because the app went to the background. |

The `sign_object.*` tokens are Python exception prefixes for the agent, not client text.

## 12. Left, and on whom

- **Edge 47.0.1**: `MeshHandle::suspend/resume/set_load_pressure`; then uncomment the
  `EDGE-47.0.1` block in `src/edge_hooks.rs`. Per-leg call series on `CallWire` for the "?" panel.
- **Persist**: a `location_proof` producer (§7).
- **Client**: the call "?" panel reads `/v1/node/telemetry/otlp/metrics`; the 4 ids of §11;
  whether it still reads `/v1/federation/{identity,metrics}` (§6).
- **Server, next**: a host sampler for `report_pressure` (0.5's `capacity_monitor`); 0.5's
  remaining node-state signals as persist 62 grows readers; the fold's adapter router (#917).

## 13. Wheel and binary

Built from `3de71ed4` (the code of this rev; later commits add only this FSD) through the build
scheduler: the binary `cargo build --release --offline --bin ciris-server` (346 s, memory peak
5.82 GB), then the wheel `maturin build --release --strip --offline --auditwheel skip -i python3`
(344 s, peak 6.83 GB). Each replaced rev 19's copy at the same path; checksums also in
`/tmp/claude-1000/ciris06-wheel/SHA256SUMS.rev20`.

| | path | sha256 | size |
|---|---|---|---|
| release wheel | `/tmp/claude-1000/ciris06-wheel/ciris_server-0.5.255-cp310-abi3-linux_x86_64.whl` | `7060440140d69d886607f5beec029353e2fb5be9e162dd90d5c991d83509b690` | 33,452,539 |
| release binary | `/tmp/claude-1000/ciris06-wheel/bin/ciris-server` | `5cd552b0d7949bc017bb2e6f0fea452cf7703ba3617a2337ec6ba888299cf1e8` | 74,433,104 |

Wheel smoke: `tests/python_module_smoke.py` **SMOKE OK** (`smoke_rel_module_rev20.txt` beside the
wheel). Binary by hand on a fresh home (`smoke_rel_binary_rev20.txt`): `--version` names persist
62.0.2 (54d0c9ab), edge 47.0.0 (ad0b2103), verify 23.9.0 (5deb3b44); `/health` in 2 s; the log
reads `mesh started (edge 47)` then the `LIFECYCLE … (EDGE-47.0.1)` line; `GET /v1/self/identity`
and `/v1/health` `data.node` carry the same key id; `GET /v1/node/state` (loopback) answers
owner, mesh (started, destination), disk, lifecycle; `GET /v1/node/telemetry/otlp/metrics` answers
`ciris.edge.mesh.events`, `ciris.edge.layer` and the seven `ciris.server.*` series; the old
`/v1/telemetry/otlp/metrics` is 404; SIGTERM stops it (`node stopped`). The version string is
still 0.5.255 (no bump).
