# CIRISServer: working notes for Claude

This file records what is not obvious from the code. Design lives in `FSD/`;
the harness design is `FSD/SERVER_0_6_HARNESS.md`.

## The native harness (`harness/native`)

Real `ciris-server` nodes on one machine, driven over their own HTTP API.
No Docker, no test build: every node is the production binary.

```
cargo build --bin ciris-server
cp target/debug/ciris-server ~/.cache/ciris-server-under-test     # run a COPY
python3 -m harness.native <scenario> --binary ~/.cache/ciris-server-under-test --work DIR [--keep]
python3 -m harness.native down --work DIR                          # stop a --keep mesh
python3 -m harness.native topologies
```

- Run a copy of the binary: `cargo test` and later builds replace
  `target/debug/ciris-server` under a running mesh.
- Exit code 0 is PASS. The record is `DIR/report.json`; each node's log is
  `DIR/<node>/node.log`. A failed step carries the matching log lines.
- A scenario is a topology plus stages (`SCENARIOS` in `scenarios.py`,
  topologies in `topology.py`). To add one: write `stage_<name>(ctx)`, add it
  to `STAGES`, add a `SCENARIOS` entry.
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
P="python3 -m harness.native peer"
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
  (`tools/check_server_localization.py --strict`).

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
