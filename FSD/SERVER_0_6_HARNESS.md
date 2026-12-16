# Server 0.6: the test harness (native mesh, canonical first, the roll)

Branch `feat/0.6-harness` (from `feat/0.6-v62-47` at `070ac99e`). The harness that drives
0.6's own routes on real `ciris-server` processes, the roll rehearsal, and what was removed
because it only served 0.5. §8 is the record of the runs this write-up rests on.

> **Moved (2026-12-16):** the harness is `ciris-harness server` in CIRISHarness
> (`src/ciris_harness/server/`, `docs/server.md`), and `harness/native` is gone from this
> repository. Read `python3 -m harness.native` below as `ciris-harness server`, and
> `harness/native/` as that directory. `test_anchor_env.yml` is now in `tests/fixtures/`.

## 1. What it is

`python3 -m harness.native` (stdlib Python; YAML only for a `.yaml` topology file). Each node
is one process, started as 0.6 starts it:

```
ciris-server --home <work>/<node>/home --listen 127.0.0.1:P --bootstrap <host:port,...|none>
```

The read API binds P+1. Ports come from 4600–4799 only. `--bootstrap` IS the node's dial set
(0.6 bakes no canonical hints), and every node is given one explicitly, `none` included, so a
harness node never dials the live canonical or anything else outside the mesh.

Two failure modes of a 0.6 boot are checked by name on every start (`mesh.Node.start`):

- the process exits during boot → the step fails with the log tail;
- a taken mesh port does not stop a 0.6 node: it logs `mesh: host-side start step failed …
  Address already in use` and serves its HTTP API with no mesh. The harness reads the log since
  that start for the line, and `GET /v1/federation/metrics` for `mesh_started: true`, and fails
  the boot naming whichever is wrong.

Defaults to a **production binary** (`cargo build --bin ciris-server`). See §2 for test-anchor.

## 2. The canonical, and why there is no synthetic-root canonical on 0.6

A production build bakes the real genesis, so a harness canonical is not a trust root of its
own: it is the mesh's rendezvous and relay, booted first, with every other node bootstrapping
to it. It is claimed by an operator identity (as the live canonical is owned), unless the
topology says `claim: false`.

A local trust root (a synthetic genesis) needs a `--features test-anchor` build plus the
`CIRIS_TEST_*` env. On 0.6 that path refuses at boot, in the code, unconditionally:

- `src/test_bless.rs` `maybe_test_bless_self`: with `CIRIS_TESTING_MODE=true` and a
  `CIRIS_TEST_TRUST_ROOT_SEED` it bails `0.6: test bless not ported (the v39 self KeyRecord is
  gone)`;
- `src/compose.rs` `install_test_genesis_bundle`: a `CIRIS_TEST_GENESIS_BUNDLE` bails `the 0.5
  ceremony-outputs installer is gone in 0.6` (persist 62 deleted
  `install_test_ceremony_outputs_json`).

So the harness runs production binaries only. The anchor env moved out of the retired
`harness/mesh-repro/docker-compose.yml` into `harness/native/test_anchor_env.yml` (same
`KEY: "value"` lines; `tests/anchor_block_verifies.rs` reads it there) for the day the bless is
ported. Nothing in the 0.6 harness sets it.

## 3. Topologies

A topology is a list of nodes (`harness/native/topology.py`), as JSON or YAML (`nodes: [...]`):

| key | meaning |
|---|---|
| `id` | the node's name (its directory under the work dir) |
| `canonical` | booted first; dials only the canonicals in its own `dial`. Every non-canonical node bootstraps to EVERY canonical |
| `claim` | claim it over the console claim (default: true for a person's node, false for a canonical) |
| `dial` | extra nodes this node dials directly, by id; each must boot before it |
| `fold` | boot it as agent 3.0 does (`fold_node.py` under the 0.6 wheel) instead of the binary |

Boot order: canonicals in the order given, then the rest in the order given. A dial to a node
that boots later, an unknown key, or a folded canonical is refused before anything starts.
Built-ins (`python3 -m harness.native topologies` prints them):

| name | nodes |
|---|---|
| `pair` (default) | `canonical` (claimed); `alice`; `bob` (also dials `alice`) |
| `pair-via-canonical` | `canonical`; `alice`; `bob` — the people reach each other only through the canonical (see §7) |
| `pair-direct` | `alice` (bootstrap `none`); `bob` dials `alice` — the proven two-node recipe |
| `pair-two-canonicals` | `canonical-1`; `canonical-2` (dials `canonical-1`); `alice`; `bob` (dials `alice`) |
| `fold-pair` | as `pair`, `bob` folded |

## 4. Scenarios

```
python3 -m harness.native <scenario> --binary target/debug/ciris-server \
    [--topology pair|<file>] [--work DIR] [--keep] [--include-known-red] [--arrive-wait 180]
```

Each scenario is a list of stages on one mesh; each step proves one thing and records it
(`Steps`, one JSON line per step); a failed step records what it means and the node log lines
that decide it, and the run goes on where the mesh is still usable, so one run reports every
red. `<work>/report.json` holds every step, every node's URL, token, person, log and the
binaries it ran. Exit: 0 pass (known reds and skips included), 1 a failed step, 2 broken (a
stage a later stage needed did not stand).

| scenario | stages | proves |
|---|---|---|
| `claim` | boot, claim | each node boots canonical-first with its mesh up; the console claim (`identity create` + `claim --claim-pin-file`) ends first run and `GET /v1/auth/me` names the owner (`root:<key>`) |
| `contact` | + contact | own contact code (200); add by the other's node `contact_code` (lists the node); add by fed ID (known red #920) |
| `chat` | + chat | `POST /v1/chat {key_id, introduction: <B's /v1/self/device-rows rows_hex>}` → room + invitation; B lists it on `/v1/self/invites` and accepts; a message A→B and B→A opens on the other node. The no-introduction path is known red (#921) |
| `room_file` | + chat, room_file | a 20 KB `POST /v1/chat/{room}/files` → 201; A reads the same bytes back (`sha256`, `data_base64`); listed. B pulling it is known red (edge 47.0.1); body+file in one message is known red (#922) |
| `call` | + chat, call | A rings (`POST /v1/chat/{room}/call {alert: ring, video: true}`); B lists it on `/v1/calls/ringing` naming A's person; B answers (joins the same `call_id`); A's state lists two attendees; a 3000-byte video frame A writes on its frames socket opens on B's; A rings again with its socket open; B declines busy → `{declined: true, caller_told: true}`; A's socket carries `{type: declined, person}` |
| `traces` | + traces | `GET /v1/traces`: 403 `traces.owner_session_required` with no bearer and a bad one, 200 for the owner, 404 for an unknown trace (FSD/SERVER_0_6_TRACES_LOCAL.md §6) |
| `fold` | boot (fold-pair), claim, chat, call | as `call`, with Bob booted as agent 3.0 boots (§4.1) |
| `all` | boot, claim, contact, chat, room_file, call, traces | everything on one mesh |

The frames socket is a stdlib WebSocket (`mesh.WebSocket`) with the owner's bearer; a frame is
`[1, codec, 0, 0, 0] + payload` (`src/call_frames.rs`), and the node's frames carry the payload
verbatim, which is what B's side matches.

### 4.1 The fold

`fold_node.py` is agent 3.0's boot on 0.6 (the agent is the brain only, `CIRIS_EDGE_DISABLED=true`;
the node owns mesh and identity): open `ciris_server.Engine` on the node's store under the
agent's federation alias (`CIRIS_AGENT_ID`, default `ciris-agent-bootstrap`,
`create_identity_if_missing=True`, as CIRISAgent `persistence/db/core.py`), then
`serve_with_python_adapter(adapter, home, alias, listen=, bootstrap=)` (as `runtime/node_fold.py`).
It runs under a Python whose `ciris_server` is the 0.6 wheel: `--fold-python` or
`HARNESS_FOLD_PYTHON` (checked: has `serve_with_python_adapter`, has no `.edge`). Without one the
scenario is `SKIPPED` with that reason. The adapter is the agent's own `BrainAdapter` when
`--agent-dir` / `HARNESS_AGENT_DIR` names a checkout importable from that Python; otherwise a
stub with the 14 brain prefixes, and the run records a `SKIPPED` step naming why the agent's
adapter did not import. Either way the boot step proves `/v1/agent/status` on the node reaches
the brain's upstream.

### 4.2 Known red

A step over a filed, open defect is declared with its issue (`scenarios.KNOWN_RED`). By default it
is not run and is reported `KNOWN_RED` with the issue, so a run on today's tree is green. With
`--include-known-red` it runs: still red → a FAIL naming the issue; green → `FIXED`, and the
mark comes off.

| issue | steps | the defect |
|---|---|---|
| CIRISServer#920 | `contact:by_fed_id` | a bare fed ID is refused `contacts.unknown_fed_id` until persist 62.0.3's `person_directory` and edge's fetch of the person's rows. The code paths are fixed (844c0a74): `contact:own_code` and `contact:by_code` (the node's `contact_code`) are ordinary steps |
| CIRISServer#925 | `roll:call@after-<person>` | a call never connects after a person's node restarts (ring, answer and decline arrive; no attendee, no frame) |
| CIRISServer#926 | `chat:invited_via_canonical` (topologies where the people don't dial each other) | relay-only pair chat: the invitation never crosses through the canonical |
| CIRISServer#921 | `chat:open_without_introduction` | `POST /v1/chat` without an introduction answers `invitation_id: null` |
| CIRISServer#922 | `file:body_and_file` | a message with a body AND a file drops the body |
| edge 47.0.1 | `file:pulled_across` | a room file pulled across nodes: edge's bulk sender lands in 47.0.1 |

## 5. The roll: canonical first

```
python3 -m harness.native roll --binary OLD --roll-to NEW [--topology pair] [--no-call]
```

1. Boot the topology on OLD; claim; open the pair room; chat both ways; a call (as §4).
2. Replace binaries one node at a time with NEW, in `topology.roll_order`: the canonical(s)
   FIRST, then every other node in boot order. Each replacement is a SIGTERM to that node's own
   process group, then a start of NEW on the same home and ports.
3. After each replacement, on the mixed mesh: the node came back on the SAME identity (node key
   from `GET /v1/federation/node-code`, mesh signer from `GET /v1/federation/identity`); its
   owner's session still answers (else a fresh `ciris-server login`, recorded); a new message
   each way between the two people; a call (ring, answer, a video frame, a busy decline heard).
   Every step names which nodes run OLD and which NEW.

A fold node is not rolled (it runs the wheel); the step is `SKIPPED` with that reason. Rolling
a build to itself, or debug → release, rehearses the restart path; two different builds also
rehearse the mixed mesh.

## 6. What was removed, and why

| removed | why |
|---|---|
| `harness/mesh-repro/` (15 compose files, Dockerfile, 13 run scripts, `scenarios/*.sh`, `lib/`, `agent_boot.py`, `chat_drive.py`, `pack_wheel.py`, `node_boot.sh`, `probe.sh`, README) | the 0.5 Docker mesh: boots with `--key-id ciris-canonical-1` and `config set` (not ported in 0.6), a test-anchor wheel and the synthetic-root canonical (§2: refuses on 0.6), and drives 0.5 surfaces (trace flow to a scoring canonical, consent, peering, genesis ceremony, self files over `cohort=self`). Nothing on 0.6 needs it; its anchor env moved to `harness/native/test_anchor_env.yml` |
| `harness/ui-chat/` | 0.5 Compose Desktop client driven in three containers against a mesh-repro canonical, with consent given in the UI; depends on mesh-repro |
| `harness/native/scenarios.py` (0.5, 4589 lines: `remote_admin`, `halt`, `halt_agent`, `final_genesis`, `mint_accord_root`, `two_seats`, `add_device`, `contact_edges`, `pair_*_announced`, `kex_*`, `relay_rig`, `person_store`, `decisions`, `corpus`, `peer_pair`, `fresh_claim`, `owner_key_tpm_appears`, `av_*`, `big_room`, `room_takedown`, `chat`, `room_file`) | they drive surfaces 0.6 removed: qaadmin and `test-admit-peer`, `POST /v1/federation/peering` and `self-key-record` (serves null on 0.6), `--cohort-scope self` claims and `/v1/files?cohort=self`, SAS, the accord ceremony and halt routes (not mounted), `/v1/federation/announce`, the 0.5 split home (`CIRIS_TEST_CONFIGURED_KEY_TYPE`, `SPLIT_HOME`), the Docker per-node netem mode. Replaced by the 0.6 scenarios of §4 |
| `harness/native/mesh.py` (0.5) | `config set net.listen_addr` / `net.bootstrap_peers` (0.6: `--listen` / `--bootstrap`), the anchor env from mesh-repro, the test-anchor binary check, peering and transit-route helpers. Rewritten for 0.6 |
| `harness/native/topology.py` (0.5 builder, 1624 lines), `runner.py`, the `build` / `derive` / `run` verbs | the CSD/4 builder: every relation drives a 0.5 route (accord ceremony, peering, consent, families, evictions). The catalogue model itself stays (below) |
| `harness/native/topologies/` (`csd-091…107`, `selffiles`, `bigfile`, `bigfile-quick`) | inputs of that builder |
| `harness/native/room_ladder.sh`, `room_report.py` | the 0.5 room-cap ladder over `big_room` on a test-anchor binary |
| `harness/native/docker/Dockerfile`, `shapes/person-store.json` | the Docker per-node mode and `person_store`'s shape file |
| `tests/support/accord_batch.rs`, `fixture_actor.rs`, `revocation.rs` | no test includes them on 0.6 (their suites, the trace emitter batch, the v39 actor fixture and the revoked-after gates, were deleted with their surfaces); §8.4 |

Moved, not removed: the CSD/4 catalogue model (`model.py`, `test_model.py`, the catalogue and
requirements) is now `harness/csd4/` (`python3 -m harness.csd4 evaluate|plan|trace`). Its static
rules are `harness/csd4/rules.py`; the 0.5 builder's relation set is frozen there, so
`csd4-traces.json` (a release asset CIRISClient's checker pins) is byte-identical (sha256
`c2df891b…`, before and after). Kept as is: `harness/traces_pairing/` (0.6's trace pairing and
smoke kit, FSD/SERVER_0_6_TRACES_LOCAL.md §7–§8).

Workflows: `ci.yml` runs `harness.csd4` for the model and `harness.native call` on a production
debug binary in place of the 0.5 `remote_admin` and `SPLIT_HOME` steps; `mesh-harness.yml` is one
job, the harness-profile binary, `all` then `roll` (the build rolled to itself), logs uploaded;
`release.yml` and `scripts/preflight.sh` read the new paths.

## 7. Found by the harness

Beyond #920–#922 and edge 47.0.1. None of these is marked known red: none has an issue yet.

1. **A call never links after a person's node restarts.** In the roll, after `alice` (the
   caller) restarts, on the same build or a new one: chat still crosses both ways, the ring
   reaches B (`by.person` set), B answers (`call: answered the ring … outcome=delivered`,
   `joined as the member … opened=false`), but A's call never lists B (`call:both_in_NOT`) and
   no frame crosses (`call:media_NOT`). The decline still reaches A. Restarting the canonical
   does not cause this; restarting either person's node does, and it stays broken after both
   have restarted. Seen on rev22 → this branch's debug build, and on this build rolled to
   itself (§8.2). The mesh-harness workflow's roll is red on this until it is fixed.
2. **Relay-only pair chat: the invitation never reaches B.** On `pair-via-canonical` (both
   people bootstrap only to the canonical), `POST /v1/chat` answers 200 with an invitation id,
   A logs `invitation … sealed to 1 binding key(s)`, and B has not listed it 300 s later. With
   `bob` also dialling `alice` (the default `pair`) it arrives in about 2 s. Seen on rev22 and
   on this build.
3. **The rev22 release build and the 0.6 wheel in the fold run predate 070ac99e.** A decline
   answers without `declined: true`, and the ring's `by.person` is null. On this branch's
   build (which includes 070ac99e) both pass. A canonical rolled from a rev22 build is red on
   these steps until the people's nodes are rolled too (§8.2).
4. **Agent 2.23.3 cannot fold on 0.6.** `~/CIRISAgent` is `release/2.23.3`; its
   `persistence/_substrate.py` imports `ciris_server.edge`, which the 0.6 wheel does not have.
   The fold scenario runs on the stub brain and records the agent's adapter as SKIPPED until
   a 2.24 install exists.
5. **A `--features test-anchor` build does not compile.** `src/accord.rs:238`: `cannot find
   function err in this scope` (from 606c30e6). The test-anchor tests cannot be checked.
6. **56 of the 166 test targets do not compile on default features** (`cargo check --tests
   --keep-going`): for example `accord_ceremony_keys` (it imports `ciris_server::final_genesis`
   and `genesis::effective_accord_holder_records`, both gone in 0.6), and all six users of
   `tests/support/drive_fixture.rs` and all five of `owned_node.rs`. This was already broken
   on the base branch: no error names a file this branch removed, and no test names the three
   removed helpers.
7. **Port reuse after a stop.** A port in TIME_WAIT counted as taken until the check bound
   with `SO_REUSEADDR`, as the node itself binds. The first roll attempt went BROKEN on this
   (`canonical: port 4600 or 4601 is taken before boot`). This was a harness defect and is fixed
   in `mesh.port_pair_free`.

## 8. The runs

Binaries: `rev22` = the 0.6 release build of Dec 1; `mine` = `cargo build --bin
ciris-server` on this branch (ciris-server 0.5.255, persist 62.0.2, edge 47.0.0, verify
23.9.0). Fold: a venv holding the 0.6 wheel (ciris-server 0.5.255, built before 070ac99e).

### 8.1 Scenarios

`all` on `mine` (exit 0; the order is the run's):

| step | result |
|---|---|
| boot canonical / alice / bob (canonical first, mesh up) | pass (1.0 s each) |
| claim ×3 (first_run true → false, owner named) | pass |
| contact:own_code, by_code, by_fed_id | KNOWN_RED #920 |
| chat:open_without_introduction | KNOWN_RED #921 |
| chat:open, invited (2.1 s), accept, alice→bob (2.8 s), bob→alice (2.4 s) | pass |
| file:upload (201), read_back (same sha256), listed | pass |
| file:pulled_across | KNOWN_RED edge 47.0.1 |
| file:body_and_file | KNOWN_RED #922 |
| call:open, ringing (3.0 s, names person), answer, both_in (2), media (video frame received), decline (declined + caller_told), declined_heard (names person) | pass |
| traces alice / bob (403 no bearer, 403 bad bearer, 200 owner, 404 unknown) | pass |

`call` on `next` (a Dec 2 build that includes 070ac99e): pass (exit 0).

`all` on `rev22`: FAIL on `call:media_NOT` (with the opaque codec the harness first sent, it
is now sent as video), `call:decline_NOT` and `call:declined_heard_NOT`; everything else as
above. The media failure was the harness's codec: with codec 0x01 the frame crosses on both
`rev22` and `mine`.

`fold` on `mine` with the fold venv: boot (bob folded, 2.1 s), `fold:brain_proxy` pass
(`/v1/agent/status` → the stub brain), `fold:agent_adapter` SKIPPED (§7.4), claim ×3 pass, chat
pass, call: media and both_in pass; `ring_names_person_NOT` and `decline_NOT` FAIL from the
wheel's pre-070ac99e build (§7.3).

`chat --topology pair-via-canonical` on `mine`: `chat:invite_NOT` after 300 s → BROKEN (§7.2).

### 8.2 The roll

`roll --binary rev22 --roll-to mine` (exit 1):

| step | mesh | result |
|---|---|---|
| all-old: chat both ways, call | all OLD | chat pass; call media pass; ring person / decline red (§7.3) |
| roll:canonical | canonical NEW | same identity, 6.1 s down to up, session kept |
| after-canonical: chat both ways (2.1 s), call | | chat pass; call both_in + media pass; ring person / decline red (alice and bob still rev22) |
| roll:alice | canonical, alice NEW | same identity, 6.1 s, session kept |
| after-alice: chat (6.2 s / 0.1 s), call | | chat pass; call both_in_NOT, media_NOT (§7.1); decline heard naming person |
| roll:bob | all NEW | same identity, 6.1 s, session kept |
| after-bob: chat (2.5 s / 2.4 s), call | | chat pass; ring names person, decline true; both_in_NOT, media_NOT (§7.1) |

`roll --binary mine --roll-to mine` (exit 1): all-old and after-canonical pass in full (chat,
ring with person, answer, both in, video frame, decline true, heard). after-alice and
after-bob: chat pass, ring/answer/decline pass, `call:both_in_NOT` and `call:media_NOT` (§7.1).
Every node came back on the same identity with its session kept.

### 8.3 CSD/4

`python3 -m harness.csd4 evaluate`: OK. `pytest harness/csd4/test_model.py`: 23 passed.
`csd4-traces.json` sha256 `c2df891b…`, identical before and after the move.

### 8.4 Compile

`cargo check --tests --keep-going` (default features): no error names `accord_batch`,
`fixture_actor` or `revocation`, and no file under `tests/` refers to them. The 56 targets that
do not compile were already broken on the base branch (§7.6). Every remaining support helper has
at least one includer.

## 9. The field baseline the harness can't reach yet

On 2026-12-02 two real installs on 0.5.255 (edge 45.3.1), each behind its own home NAT, held a
13.5-minute video call over a punched direct link. The call survived the link dropping back to
relay. FSD/FIELD_BASELINE_2026_12_02_NAT_VIDEO_CALL.md has the timeline. The `call` scenario
proves the call wire on loopback only; no topology here has a NAT between the people. Until one
does, the roll must re-prove that call in the field: a punched direct link, and fallback to relay
mid-call.
