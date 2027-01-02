# CIRISServer: working notes for Claude

This file records what is not obvious from the code. Design lives in `FSD/`;
the harness design is `FSD/SERVER_0_6_HARNESS.md`.

## The harness (`ciris-harness server`, in CIRISHarness)

The scenarios live in https://github.com/CIRISAI/CIRISHarness
(`src/ciris_harness/server/`, `docs/server.md`). This repository keeps no
copy: it holds the run specs (`harness/runs/`) and `ciris-harness.json`. Fix
or add a scenario there. Use the version the workflows pin:

```
pip install "ciris-harness[gpa] @ git+https://github.com/CIRISAI/CIRISHarness@v0.11.0"
```

Real `ciris-server` nodes on one machine, driven over their own HTTP API.
No Docker, no test build: every node is the production binary.

```
cargo build --bin ciris-server
cp target/debug/ciris-server ~/.cache/ciris-server-under-test     # run a COPY
ciris-harness server <scenario> --binary ~/.cache/ciris-server-under-test --work DIR [--keep]
ciris-harness server list --binary ~/.cache/ciris-server-under-test --work DIR --lanes 4   # the full list
ciris-harness server down --work DIR                               # stop a --keep mesh
ciris-harness server topologies
```

- Run a copy of the binary: `cargo test` and later builds replace
  `target/debug/ciris-server` under a running mesh. An integration test run
  rebuilds that binary too, so a copy made "after the build" can predate
  your last edit. When a result depends on a change, check the copy has it
  (`grep -a -c <a string the change added> <copy>`), not its timestamp.
- Exit code 0 is PASS. The record is `DIR/report.json`; each node's log is
  `DIR/<node>/node.log`. A failed step carries the matching log lines.
- A scenario is a topology plus stages (`SCENARIOS` in `scenarios.py`,
  topologies in `topology.py`). To add one: write `stage_<name>(ctx)`, add it
  to `STAGES`, add a `SCENARIOS` entry. One that cannot be public yet goes in a
  local folder, run with `--scenarios DIR`.
- `fold` boots a node the way the agent does and needs `--fold-python`, a
  Python whose `ciris_server` is the wheel under test.
- Known-red steps name their issue and do not fail a run;
  `--include-known-red` runs them.
- Run scenarios one at a time. A full pass is every scenario except `fold`
  (needs the wheel), `seat_churn` (load) and `add_device_hidden_owner`
  (red until CIRISEdge#1115).
- After any change to invitations, seating, room keys or the mail pass, run
  the call scenarios (`call`, `call_both`, `call3`, `call_again`,
  `call_restart`, `call_both_seat`). A seating fix once silenced call rings
  and only those scenarios showed it.

### How nodes stay apart (many nodes on one host)

- `--home` is a node's whole identity. Its keys are `<home>/identity/…`
  (the owner's under `<home>/identity/user/`), its store `<home>/data/…`,
  its logs `<home>/logs/`. Nothing is shared between homes, so any number of
  nodes run side by side. `ciris-server identity-paths --home H` prints the
  key paths.
- Never give a harness node a real home, and never copy a real home's `.env`
  into one without rewriting its absolute paths.
- Ports: the mesh listens on `p`, the read API on `p + 1`, taken from
  4600–4799.
- `--bootstrap` is always passed. `none` means the node dials nobody; a
  harness canonical is just another node in the same run. Without the flag a
  node dials the release's own canonicals, which is the production mesh.

### The production mesh, and what a harness node cannot do

- Harness nodes boot on the baked PRODUCTION genesis. The isolated scenarios
  pass every node `--bootstrap`, and that is the only thing keeping them off
  the production mesh. `Node(production_mesh=True)` (`mesh.py`; used by
  `peer.py` and `prod_churn.py`), or the binary run with no `--bootstrap`,
  dials the production canonicals, which are the genesis's serve seats. So a
  path that needs a real seat CAN be run. Do not report such a path as
  untestable; say "not run" when that is the fact.
- A node on the production mesh leaves its key record on the canonical and
  starts pulling rows from it. Keep such a run to about a minute, use a
  throwaway unclaimed home, stop it by its own PID, and say in the report
  that it was done.
- What is on the canonical can be read, read-only, from its store; the rules
  for that host (remote `timeout`, no host writes, space the calls) are in
  the session memory, not here.
- Because the genesis is the production one, its holders are real people.
  Nothing that needs a holder's voice can be made in the harness: a pipeline
  grant, an accord change, a new seat. For those, write a Rust test on
  persist's test genesis: `Engine::with_signer_test_genesis` under
  `--features test-anchor`, holders `fixture_genesis::test_key(1..=3)`.
  `tests/registry_builds.rs` stands up a granted pipeline that way and is the
  recipe to copy (key records, the owner binding voiced by the bound key
  too, the grant voiced by two holders, the owner's acceptance).

### Two facts the harness depends on

- **A contact code carries an address only when the node listens on a
  specific one.** A node on `0.0.0.0` publishes no dial hint, so nothing can
  dial it from its code (`hidden` in a topology models a node behind NAT).
- **The read API binds beside the mesh, on the listen host.** A node on
  `192.168.x.y:p` serves its API on `192.168.x.y:p+1`, not on loopback. Its
  first-run, claim and metrics routes answer only a caller whose source
  address is loopback, and a connection from the same machine to its LAN
  address does not have one. `Node.url` handles this: for a LAN-bound node it
  opens a forwarder on loopback whose connection to the node also leaves
  from `127.0.0.1` (`Node.open_door`, `flap.LinkProxy(source=…)`).

### The field peer: a second person for a real device

When a check needs a second person on a given build and the first person is
a phone or a desktop app (a contact's name, a chat, a call ring):

```
P="ciris-harness server peer"
$P up     --binary B --work W --name "Ada Test"   # isolated home, LAN address, claimed, named
$P code   --work W                                # this person's contact code -> give to the device
$P add    --work W --code <the device's contact code>
$P chat   --work W --with <the device person's key id>     # or accept the device's invitation:
$P accept --work W
$P say    --work W --room <room> --text "hello"
$P status --work W                                # contacts, rooms and messages, by display name
$P name   --work W --name "New Name"
$P down   --work W                                # the home is kept; `up` starts it again
```

- `up` starts one node with its own home under `W`, listening on this
  machine's LAN address with `--bootstrap none`, claims it with a new
  software owner key, announces it and states the name. It dials nobody and
  publishes nothing beyond the nodes it is linked to.
- A device on the same network adds the code and dials the peer. Add the
  device's code on the peer as well; a contact's own name appears only once
  the two share a room, because the name is a row in that room.
- A device on another network cannot dial a LAN address. `up
  --production-mesh` starts the node with no `--bootstrap`, so it joins the
  production mesh and can be relayed. That puts a throwaway identity on the
  production mesh: use it only when the owner asks for it.
- `up --binary NEW --work W` on an existing peer restarts the same home on
  another build.
- The owner session token is in `W/peer.json` (mode 600). Do not print it.
- The peer's read API is on the LAN address too (`mesh port + 1`).
- Inbound reach from a device depends on this machine's firewall; check it
  from the device before blaming the node.

## Routes

- After adding or removing a route, run `python3 tools/gen_routes.py`; it
  rewrites `python/ciris_server/routes.tsv`, which the wheel ships and
  `tests/routes_897_v62.rs` checks against a booted node.
  `tools/gen_routes.py --check` fails when the table is stale.
- Read the diff of the table before committing it: it should change by the
  routes you changed and nothing else.
- A new refusal id needs an entry for the localization guard
  (`tools/check_server_localization.py --strict`). The guard fails on
  existing debt, so compare its error count before and after your change;
  yours must add none.
- Both of these were missed for 0.6.11: its wheel shipped a `routes.tsv`
  without the five `/v1/auth/remember*`, `/v1/auth/oauth/link` and
  `/v1/auth/owner/password` routes (corrected in 0.6.12). Run the two tools
  before every commit that touches a `.route(` or a `reason_id`.
- A route mounted only under a condition the test node does not meet (device
  integrity, which needs its platform credentials) is listed in
  `NOT_ON_READ_API` in `tools/gen_routes.py`, because the table is checked
  against a node booted without them.

## The adapters the node runs (`src/units`, `crates/ciris-units`)

An adapter asks a service outside the mesh (a model, a search service). The
node runs it, holds its key and signs what it was answered (CC 3.1.9.4).
`src/units/mod.rs` says how the door works and how an adapter is added.

- **After any edit below `src/units/<id>/`, run `python3 tools/gen_units.py`**,
  before compiling: the manifest (`python/ciris_server/units/<id>.cbor`) is
  compiled in, and its digest names the adapter in every row it gets. Tests and
  fixtures stand outside the folder, so that they make no other adapter.
- An adapter reaches the outside through `Outside::ask` alone. The halt is read
  there, before each request and whoever asks, and a secret is opened only
  after that. Give an adapter no client of its own.
- What an adapter sends to a model is compared with what the agent's Python
  client sent (`tests/fixtures/model_requests.json`). A change of a prompt's
  words or of a member's order is a change of behaviour: models were tried with
  the old ones.
- No text of a question, an answer or a key goes into a row, a log line or a
  refusal. Refusals carry the status and the service's code words; serde's
  errors quote what they read, so they are never passed on.
- Code that is NOT of this build (a skill the agent imported, an adapter its
  owner wrote) is never run by the node. The agent runs it, where the owner let
  it in: `src/units/admission.rs` writes, registers and reads those rows
  (CC 2.7.11), and `admission_unit_rows` tells the agent before every call. Its
  model (`UnitAdmissionRow`) refuses a member it does not know, and has no word
  for a receipt that is missing: such a row is left out of the answer.
- The node's own log (`src/units/log.rs`) lies beside the node's key,
  `<home>/identity/unit_log.jsonl`. Never move it into the data folder and never
  begin another under a key that is kept: a receipt binds the service to one
  tree for good (CC 5.3.1.1).

## Rows a released client already decodes

- A member added to such a row is LEFT OUT when the node has no value for
  it. Do not send an explicit null unless the released client declares that
  member nullable: 0.6.7 candidate 1 sent `"chat_community_id": null`, and
  ciris-client 0.6.4 (which declares it `String = ""`) failed to decode the
  whole contacts list (#965).
- Before adding a member, read its declaration in the released client tag
  (CIRISClient, `client/shared/src/commonMain/.../models/`). A client can
  declare a member before the server ever sends it.
- The harness guard is `codes:row_no_nulls` in `scenarios.py`; add the new
  member's name to its list.

## Display names (0.6.7, #964)

`src/names.rs` states the model. A name is a label, never an identity. A
person's own name is a `chat:name:v1` row in each room they are in; the
owner's labels for other people and for rooms stay on the node. The harness
scenario is `names`; with a device, use the field peer above.

## Writing rows on persist 62

- The 0.5 writes (`emit_attestation_self`, `put_attestation_authored`,
  `crate::attest::emit`, `ownership::emit_signed_attestation`) answer
  `Unsupported` or fail before they reach persist. Do not call them. A row
  is: a draft from `ciris_persist::ask::produce::*`, signed
  (`rooms::Writer::of(signer).sign(&draft)`, or `Engine::sign_draft` for the
  engine's own key), put with `Engine::put_edition2_statement`, then READ
  BACK through `ask::in_force` or `ask::accord_root`. A row the door kept
  and the reader does not count is not written.
- A row put through that door never reaches the 0.5 readers
  (`session_claim::handler_for`, `delegations_to`, `reachable_under_scope`).
  Read only through `ask::*`.
- Tell a row's kind by its payload's `dimension`, not by the family id in its
  header. A family id is a pattern (`provenance:build_manifest:.target`,
  `agent_files:.kind:.platform_or_target`), so a prefix test on it matches
  the wrong rows or none (the registry refused every approval this way).
- Before writing a row "when it is missing", ask whether it was ever written
  and withdrawn. The owner's root acceptance is written only for a root the
  owner has NEVER signed an acceptance of, so a boot does not undo an
  un-trust (`mesh_genesis::owner_ever_accepted_root`; a row that is held and
  not presentable yet is no answer, and nothing is written).
- Session claims, device grants and duty conferrals are not write swaps: all
  three are off on 0.6 and each needs a server design and a client change.
  The map is on CIRISServer#995.

## The build registry (0.7.0, `src/registry_builds.rs`)

- Routes: `POST /v1/builds/draft`, `POST /v1/builds`,
  `PUT /v1/builds/{row_id}/manifest`, `GET /v1/builds/{project}/{version}`.
  They are the wire `ciris-build-sign register-edition2` speaks since
  CIRISVerify v23.16.1; the tool's `src/ciris-build-tool/src/edition2/routes.rs`
  is the other half. Change one side only with the other.
- Mounted on every node, with no switch (0.7.7, #1046; `CIRIS_REGISTRY_BUILDS`
  is gone). Public: the row's signature and the pipeline's grant are the
  authority. On a serve node `src/registry_blobs.rs` pulls every build and
  file-tree blob it lacks (#1074); the server signs no receipt after the PUT
  (Persist 63.3.1's doors do).
- A name (project and version) is a search over held rows and starts no
  fetch. A draft for a pipeline nothing is held about asks a seat for the
  rows about that key, once, and answers 202.
- Every denial by the limiter is 429 with the constant `Retry-After: 60` and
  no header that shows the limiter's state.
- `cargo test --features test-anchor --test registry_builds`; set
  `CIRIS_BUILD_SIGN_BIN` to the released tool to run it as a process (without
  it those tests print SKIPPED and prove nothing).

## The node on a phone (hosts call these)

- `ciris_server.enter_background(deadline_secs)` and `enter_foreground()` do
  nothing unless the HOST calls them; no host did before 2026-12. A host that
  calls background must call foreground on every return (nothing else
  un-pauses the loops), from one single-thread executor, never the main
  thread or an event loop.
- `calls_joined()` (joined, plus joins in flight) and `calls_ringing()` are
  what a host reads before it sleeps: a call keeps the session alive.
- `src/stall_probe.rs` logs `STALL thread`, `STALL runtime` and `STALL store`
  lines; read them before reasoning about a stall from gaps in a log. A gap
  in a log is not a stall.
- `http_log` records errors and successful non-GET requests only. A
  successful GET leaves no line.
- Every entry point called from Python releases the GIL and blocks its
  caller with no timeout. A host must not call one on its event loop.

## A test that starts a node in its own process

- One at a time: CI runs the suites with the default number of threads, and a
  process keeps one node key. Take a lock for the whole test
  (`ONE_AT_A_TIME` in `tests/local_brain.rs`).
- A second serve is a restart. It needs the first one's home (another is
  refused, `node_key_conflict`) and answers at the first one's address (of
  `set_listen_override` the first call wins).

## Reporting a check

- `cmd | grep … | head` reports the exit code of `head`, and a `head` can cut
  the errors off. Print `${PIPESTATUS[0]}` and filter for `^error`.
- Say what was run and what was not. "Type-checked" is not "run"; a test that
  plays the other side itself is not the real tool; an isolated mesh is not
  the production mesh.
