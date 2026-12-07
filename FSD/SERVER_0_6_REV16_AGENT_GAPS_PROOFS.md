# Server 0.6 rev 16: the agent's day-one gaps, a bootable wheel, release-gate proofs on v62/47

Branch `feat/0.6-v62-47`. Rev 15 ended at `04782d8b`. Pins unchanged: edge `v47.0.0`,
persist `v62.0.2`, CIRISVerify `v23.9.0`. Nothing is tagged; the version string stays
0.5.255.

## 1. Commits

| commit | what |
|---|---|
| `29c6fcaf` | the wheel boots a node (`_native.main`); `resolve_bearer`, `egress_scrub`, `consent_disclosure` |
| `189f72c7` | no route panics; the conformance route; loops off 0.5 persist APIs; `claim --help`; the three rebuilt rung proofs |
| `54687587` | owner login by key; sessions survive a restart; the 0.5 boot one-shots off; `claim --claim-pin-file`; the mesh start log; shaped-link file refusal |
| `c27497c9` | a shaped_only node's small-file pull ends by name |
| `9091367d` | shaped_only delivers no file bytes (16 KiB tier bound); `files_max_bytes` in `/v1/setup/options` |
| (this commit) | this file |

## 2. The wheel could not boot a node (coordinator priority 1)

`python -m ciris_server --home <h>`, `--help`, and the `ciris-server` /
`ciris-server-headless` scripts died with `ImportError: cannot import name 'main' from
'ciris_server._native'` (`python/ciris_server/cli.py`, `_run_node_headless`). The 0.6 thin
module had dropped 0.5's `main`.

- `src/cli_entry.rs` (new): the binary's whole dispatch (`async_main` and the verbs:
  `identity-paths`, `identity create`, `accord ...`, `claim`, `config set|get`, serve) moved
  out of `src/main.rs` into the library as `run_cli(argv, worker_threads)`. `src/main.rs`
  calls it with `std::env::args()[1..]`. `--help` / `-h` print the usage and exit 0 (0.6 had
  no `--help`; it was an unknown serve argument).
- `src/python.rs` `main()`: reads `sys.argv[1:]`, applies the Apple store defaults, builds
  the node runtime as the binary does (`node_runtime::build`, the worker floor, the 5 s
  bounded shutdown), runs `cli_entry::run_cli` with the GIL released (on a dedicated OS
  thread if the caller already has a tokio context). `import-traces` raises
  `NotImplementedError` (the legacy import is gone in 0.6).
- On SIGTERM the node stops cleanly (`node stopped` in the log, every teardown step) and
  then re-raises SIGTERM with the default action (`node_control::propagate_terminate`), as
  the binary does: the process exit status is -15, not 0.

## 3. Part A: the agent's remaining day-one names

Same Python names and signatures as the agent imports (CIRISAgent `release/2.23.3`:
`dependencies/auth.py` `ciris_server.resolve_bearer(token)`; `db/core.py`
`Engine(..., scrubber=egress_scrub)`; `routes/setup/providers.py`
`ciris_server.consent_disclosure()`). All three, and `main`, are in `__all__`.

### 3.1 `resolve_bearer(token) -> dict`

The verification is 0.6's `auth::session::resolve_bearer` (a `sess:` token's HMAC under
this process's secret, not ended by logout, its WA row present and active; a `dgrant:`
delegated grant re-checked on the graph). The owner reading is 0.6's:
`drive_auth::owner_session` (not delegated, `SYSTEM_ADMIN` + `full_access`, and the node's
owner binding through `auth::gate::require_owner_bound`), and
`auth::ownership::node_owner` of this node.

Answers `{wa_id, name, role, scopes, actor, is_owner, owner_key_id, node_owner}`: 0.5's
five members, unchanged, plus `is_owner`, `owner_key_id` (when `is_owner`) and
`node_owner`.

Refusals are `PermissionError("<token>: ...")`:

| case | token |
|---|---|
| neither `sess:` nor `dgrant:` shaped | `bearer_not_a_session` |
| not minted by this process, ended by logout, minted before a restart, WA row gone or inactive, delegated grant expired or withdrawn | `bearer_unknown_or_expired` |

An identity store that cannot be read is `RuntimeError` (an outage, not a verdict), as in
0.5. No engine open is `RuntimeError`.

**Contract change for the agent.** 0.5 answered `None` for an invalid token and the agent
maps `None` to 401 and ANY exception to 503 (`resolve_substrate_session`, "an outage is
not a rejection"). 0.6 raises `PermissionError` for an invalid token, as asked. Until the
agent catches `PermissionError` before its generic `except Exception`, an invalid token
answers 503 on the agent's API instead of 401. Owner: AGENT.

Sessions are per process (the HMAC secret is in memory): a `sess:` token resolves only in
the process that minted it, which in agent 3.0 is the embedded node.

### 3.2 `egress_scrub(envelope) -> (envelope, fields_modified, ner_ran, model_digest, applied_trace_level)`

The 0.5 function, ported. It calls persist's scrub: `crate::scrub::EgressScrubber` routes
each `complete_trace` through `ciris_persist::pipeline::scrub::scrub_trace` at the batch
level; the server copies no rules. The 0.6 `scrub_batch` was a `todo!`; the port adds one
thing: persist 62's `BatchEvent::CompleteTrace` carries `statement` (the
`trace:complete:v1` row), which is left as it came (persist scrubs a copy for publication,
`ingest.rs` step 4). `full_traces` with no NER model is treated at `detailed` and says so in
the fifth element; the returned envelope keeps its incoming `trace_level` (persist's
preservation gate). A malformed envelope is `ValueError("egress_scrub: scrub_internal: ...")`.
On this Linux build NER is configured: `full_traces` reported `ner_ran True, applied
full_traces` in the smoke.

### 3.3 `consent_disclosure() -> str`

`crate::peer::consent_disclosure_json`, the text `GET /v1/setup/consent-disclosure` serves.
The shape and every string are unchanged from 0.5 (`primary_action`,
`announce_requirement`, `independent`, `details_expandable`, `grants` [replication,
analyze], `declining_analyze`, `location`, `source_locale`); the constants it reads
(`consent:replication:v1`, `consent:state:granted`, `analyze`, H3 resolution 7) are persist
62's. **What changed underneath:** 0.6 has no producer for the two grants it describes.
`peer::emit_analyze_consent`, `emit_grant_row` and `emit_grant_supersedes` are 0.6 rev1
`todo!` stubs, so the disclosure describes consents a 0.6 node cannot yet author. Owner:
SERVER.

## 4. Coordinator priorities 2 to 4

### 4.1 No route panics

- `GET /v1/federation/conformance` panicked at `src/conformance.rs:328`
  (`wire_vocabulary_sha256`, a rev1 stub). Edge 47 exports no `WIRE_VOCABULARY_HASH`; the
  value is now persist 62's pinned `ciris_persist::wire_vocabulary::WIRE_VOCABULARY_HASH`,
  `c6bd6aa44111b226a6f204801b1afaa7153fb43296652c1f7cbc23228ac9346c` (persist's doc: the
  v1.0.1 manifest; `tests/wire_vocabulary_gate.rs` pins v1.0.3 `e0ffb58b…` for edge 45, and
  no 0.6 substrate exports a v1.0.3 hash). The route also carries `"edition": 2`
  (`ciris_verify_core::edition2::EDITION`), the member the client reads.
- `src/panic_refusal.rs`: a middleware on the whole read API. A handler that panics answers
  `501 {"error": "<METHOD> <path> is not in 0.6 yet: <panic>", "reason_id":
  "server.not_in_0_6"}`; the panic is still logged.
- `tests/every_route_answers.rs`: reads every `.route("<path>")` and `.route(CONST)` in
  `src/` (201 paths, `{param}` filled with `x`), boots the `ciris-server` binary on a fresh
  unclaimed home (`--bootstrap none`), GETs each, and fails on a reset, a timeout, or a 5xx
  with no `reason_id`; the node must still serve `/health` after. It found two real
  defects, now fixed:
  - `/v1/auth/oauth/{agent_id}/{provider}/{login,callback}` routed to one-segment
    handlers: axum's 500 "Wrong number of path arguments" on every request (a 0.5 defect).
  - `/v1/federation/people/{id}/nodes`: a bare 503 (`nodes_owned_by` Unsupported); now
    `501 federation.people_nodes_not_in_62`.

  Final run: 201 routes, `{200: 31, 204: 1, 400: 7, 401: 23, 403: 4, 404: 13, 405: 106,
  409: 1, 501: 15}`, pass. Routes that still answer through the backstop (rev1 stubs),
  owner SERVER:

  | route | rev1 stub | what porting it needs (first reading; not built) |
  |---|---|---|
  | `GET /v1/contacts` | `list_contacts` | SERVER only: 0.6 contacts are pair rooms / contact rows persist 62 already holds (`federation::edition2::contact`); a read over them |
  | `GET /v1/drive`, `GET /v1/notes` | `read_drive`, `read_notes` | SERVER only: files are `file:v1` rows in the person's rooms (`RoomsHost::put_file` / `file_bytes` exist); a drive is a read of the self room's file rows |
  | `GET /v1/files/{id}`, `/meta` | `read_file`, `file_meta` | SERVER only: `ask::blobs::file_row_of` + `RoomsHost::file_bytes` |
  | `GET /v1/files/{id}/custody` | `file_custody` | PERSIST: 62's `FileRow` has no custody member (the 0.5 custody record); needs a 62 custody read or the route is retired |
  | `GET /v1/families/{id}/invites` | `list_invites` | SERVER: 62 has no `GroupScope::Family`; invites are membership rows (`ask::produce` membership stages, `ask::seats::pending_of`) |
  | `GET /v1/federation/peers/{id}/sas` | `get_peer_sas` | EDGE: edge 47 exposes no SAS for a peer link (only the pairing word list); needs an edge read, or the route is retired |
  | `GET /v1/trust-root`, `/bundle`, `/transit-row` | `list_roots`, `serve_bundle`, `serve_transit_row` | SERVER, over persist 62's genesis plane (`edition2::genesis`, `put_genesis_bundle` / `import_genesis_bundles`); a held-bundle read is needed from PERSIST if none is public |
  | `GET /v1/accord/final-genesis`, `/recovery-keys`, `GET /v1/accord/genesis/remint-source` | final-genesis `load`, `recovery_keys`, `genesis_remint_source` | SERVER: the 0.5 ceremony state (`CeremonyState::from_json`); persist 62 has its own `ceremony` module. Likely retired in 0.6 (the real genesis is signed); a decision, not a port |

  `src/` still holds 214 `todo!` outside `src/gone` (most on POST routes, loops or
  claimed-node paths this sweep does not reach); the backstop answers any that a route
  reaches. A sweep of a CLAIMED node and of the POST routes is not in this rev.

### 4.2 CIRISPersist#329 in the loops

Measured on a fresh node, then a claimed one (§4.3), every source of `has no DirectoryOp`:

| caller | 0.5 API | became |
|---|---|---|
| `config_reconcile` (every tick) and the conformance declaration (`graph_config::get_config(conformance.profiles)`) | `scope::build_caller_admission` + `list_attestations` over `config:*` | the config plane is empty on 62: `graph_config::live_config_rows` returns an empty snapshot (every knob is its baked default) without the warning. 0.6 has no `config:*` writer (`config set` not ported); the 0.5 read is left in place behind `CONFIG_PLANE_ON_62_IS_EMPTY` for the port |
| `device_release` (every minute) | `admission::owner_of` + `attestations_to_all` (0.5 `delegates_to` rows) | **removed** from compose and from `loop_cadence::LOOPS` (now 4 loops). Nothing on persist 62 writes a release it could see. A released 0.6 device does not wipe itself yet; `wipe_if_released` at boot (a marker file) stays. Owner: SERVER (a 62 release watch over `ask::seats`) |
| the self-roster sweep in the `self_room` tick | `Engine::execute_self_roster_due` (persist 62: retired) | **removed** from the tick; a held roster change concludes on its answers |
| boot one-shots (compose): consent re-sign as owner (×2), owner key-record heal, agent anchor, owner root acceptance; first-run claim: agent anchor, owner root acceptance | `admission::owner_of`, then 0.5 planes | **removed** (54687587). Each began at `owner_of` and, past it, reached rev1 `todo!` stubs inside `compose::serve` (`peer::emit_grant_row` / `emit_grant_supersedes`, `node_key::publish_*_occurrence`, ...). Obsolete on 62: consent grants have no 0.6 producer; a 62 `key:record` is self-signed and binds its subject by construction (no #606 heal); the split home is not ported; 62 roots through the genesis bundle, not `delegates_to(owner → root)`. Proven by `claimed_node_restarts` (§4.4): a claimed node restarts twice, no panic, no `owner_of` warning |

After 189f72c7 a claimed node, watched for two minutes, logged no `build_caller_admission`
line and `owner_of` only at boot and at the claim; after 54687587 those are gone too.

### 4.3 Claiming a 0.6 node from a script

No test-only path is needed: the existing remote-claim CLI works on 0.6 (verified on the
rev 16 release binary against a fresh node). `ciris-server claim --help` now prints its
usage; the owner's seed never goes on a command line (`identity create` mints it into the
owner home).

```sh
B=ciris-server            # or: python -m ciris_server
NODE=/tmp/n; OWNER=/tmp/o; P=47311
$B --home $NODE --listen 127.0.0.1:$P --bootstrap none &          # read API on P+1
until curl -sf http://127.0.0.1:$((P+1))/health; do sleep 1; done
CODE=$(curl -s http://127.0.0.1:$((P+1))/v1/federation/node-code | jq -r .code)
PIN_FILE=$(curl -s http://127.0.0.1:$((P+1))/v1/setup/status | jq -r .data.claim_pin_file)
$B identity create --backend software --home $OWNER                # the owner's key, minted once
$B claim --home $OWNER --backend software --node-code "$CODE" \
   --claim-pin-file "$PIN_FILE" --target-url http://127.0.0.1:$((P+1))   # or --claim-pin-file - (stdin)
$B login --home $OWNER --backend software --target-url http://127.0.0.1:$((P+1))   # a new session, any time
```

`OWNER=$NODE` (the owner's key minted in the node's own home) gives the node the owner's
pen: a room row is signed by the person, so a node without the pen refuses to found a room
(`community.author_signer_unavailable`, 403); a remote owner home claims and logs in but
cannot author rooms on that node. `--claim-pin <pin>` still works; `--claim-pin-file`
keeps the PIN out of argv.

`claim` drafts the owner binding in an in-memory engine of the owner's key, signs it, and
POSTs `/v1/setup/root` (the request `claim_v62` drives through the router). It prints
`✅ claim accepted` and the 201 body: `identity_key_id` (the owner), `wa_id`, `role:
SYSTEM_ADMIN`, `owner_binding_attestation_id`, and an owner session `access_token`. After
it `GET /v1/setup/status` answers `setup_required: false`. The PIN is in the 0600 file
`claim_pin` in the node's home (also printed in the node's log at first boot).

### 4.4 The owner logs in with their key; sessions survive a restart

0.5's owner login after the claim was a password (`POST /v1/auth/login`) or an OAuth / device
grant; the session secret was process memory, so the claim's session died at the first
restart and a key-only owner had no way back in.

- **Routes** (`src/auth/owner_login.rs`):
  - `POST /v1/auth/owner/challenge` → `{challenge, node_key_id, domain:
    "CIRIS-OWNER-LOGIN-V1", expires_in: 120}`; 32 random bytes, base64url, single use.
  - the owner's composite key signs `CIRIS-OWNER-LOGIN-V1 0x00 <node_key_id> 0x00
    <challenge>` (persist `LocalSigner::sign_composite`);
  - `POST /v1/auth/owner/login` `{key_id, challenge, signature_base64}` → the
    `/v1/auth/login` body (`access_token`, `token_type`, `expires_in`, `role:
    SYSTEM_ADMIN`, `user_id`). Checks in order: the challenge is live and is consumed;
    `key_id` is `auth::ownership::node_owner` of the node; the signature verifies under
    the composite key of the held `key:record`; `wa-root-<key_id>` exists and is active.
  - refusals: `auth.owner_login.challenge_unknown` 401, `auth.owner_login.not_the_owner`
    403, `auth.owner_login.bad_signature` 401, `auth.owner_login.unowned` 403,
    `auth.owner_login.no_key_record` / `no_owner_account` 409, `bad_request` 400.
- **CLI**: `ciris-server login --home <owner home> --target-url <http://host:port>
  [--backend software|platform-sealed|pkcs11]` prints the session JSON
  (`ciris-server login --help`). The owner id is derived from the key (RFC 9679).
- **Sessions survive a restart** (`auth::session`): the HMAC secret and the logout set are
  kept in a sealed store the engine opens under its one key root
  (`Engine::open_mls_state`, `<data_dir>/session_state.kv`, namespace `server_sessions`),
  loaded before the router is served. A token's nonce now carries its expiry,
  `<unix_secs>~<rand>`, under the MAC; `resolve_bearer` refuses it once expired (the
  24 h lifetime was advisory before). A logout is written through and reloaded; expired
  logout entries are dropped at load. A token minted before this rev carries no expiry
  and is refused (it was minted under a process secret that no longer exists anyway).

Tests (both pass): `owner_login_v62` (in process: a 1 s session answers `/v1/auth/me` 200
then 401; the owner's key logs in, the session answers 200 `SYSTEM_ADMIN`; a used
challenge, a non-owner key, and the owner's id with another key's signature are refused by
their tokens) and `claimed_node_restarts` (the binary: fresh home, `identity create` in the
node's home, `claim --claim-pin-file`; restart: `/health` 200, the claim's session
`/v1/auth/me` 200, `ciris-server login` → `SYSTEM_ADMIN`, another person's key →
`auth.owner_login.not_the_owner`, `GET /v1/communities` 200, `POST /v1/communities` 201,
post and list a message 200; `POST /v1/auth/logout` 204, a third start, the logged-out
session 401 and the login's session 200; no panic in any of the three boots).

### 4.5 The mesh start log

`mesh started (edge 47)` now carries `shaping=` (the applied position and class, e.g.
`One(Offering) (class Server)`, or `none (no first-run choice; no shaper)`),
`relay=default|opted_out` and `anonymous=` beside `announced=`.

### 4.6 Files on shaped links

The shaped tier carries ROWS only (edge, Eric 2026-12-01). Its whole-file bound is
16 KiB (edge 47.0.1; edge 47.0.0's `MAX_SHAPED_FILE_BYTES` still says 64 KiB), and a small
file will reach a shaped_only node only inside a row, a member persist does not have yet.
So in 0.6.0 a shaped_only node delivers no file bytes at any size.

`src/rooms.rs` `shaped_link_allows`, run before an upload and before a pull of bytes not
held here, on a node whose mesh started `shaped_only` (`MeshRuntime::shaping`):

| size | answer |
|---|---|
| over 16 KiB (`rooms::SHAPED_TIER_FILE_BOUND`) | **`mesh_shape_file_too_large`**, 413, edge's token (`TOKEN_FILE_TOO_LARGE`); rev 17 text: "Shaped links don't carry files of this size ({size} bytes)." (true before and after in-row files land) |
| at or under 16 KiB, while `setup_options::FILES_MAX_BYTES_SHAPED_ONLY` is 0 | **`mesh_wire_shape_never_shaped`**, 409: the shaper's own token (edge `mesh::wire::shaper::TOKEN_NEVER_SHAPED`, via `rooms::SHAPED_BLOB_FRAME_REFUSED`; rev 17 replaced the placeholder) |

Any other position passes (the 1 MiB inline cap still applies). `GET /v1/setup/options`
carries the limit as data, `shaping.files_max_bytes = {"off": null, "offering": null,
"shaped_only": 0}` (one constant per position in `setup_options`; `shaped_only` becomes
16384 in one line when persist's in-row member lands; `rooms` enforces whatever it says).
Documented in `FSD/SERVER_0_6_SETUP_API.md`; asserted in `setup_first_run`.

`tests/files_shaped_v62.rs` (two nodes in process, class server, each mesh started with a
first-run shaping choice; each test prints the policy edge applied and checks
`check_file_size(200 KiB)`):

| test | pair | result on edge v47.0.0 |
|---|---|---|
| `an_offering_pair_carries_files_both_sizes` | offering / offering (both meshes `shaped_only: false, offers_by_default: true`) | **expected fail** (`#[should_panic(expected = "shaped-pair file leg")]`, reason "edge bulk sender lands in 47.0.1"): 4 of 4 transfers fail (public 3,000 B, public 200 KiB, private 3,000 B, private 200 KiB). A's uploads are kept; each B pull ends after 60 s with `blob_no_candidate_holder (409): the bytes of file row … are not here yet: the pull waits (blob_no_candidate_holder)`. Counters: A `blob_wire_store_unavailable 43, mesh_shape_started 2`; B `blob_pull_rewant_silence 21, blob_pull_silent_retired 18, blob_wire_candidate_in_audience 22, blob_wire_candidate_scan 22, blob_wire_store_unavailable 40, mesh_shape_started 2, mesh_wire_shape_never_shaped 61`. 309 s |
| `shaped_only_uploads_and_pulls_end_by_name` | offering / shaped_only | **pass**: uploads on B end by name in under 3 ms each: 200 KiB and 16,385 B → `mesh_shape_file_too_large` 413; 16,384 B and 3,000 B → `mesh_wire_shape_never_shaped` 409. B's pulls of A's files (A, offering, keeps them): 200 KiB → `mesh_shape_file_too_large` 413; 3,000 B → `mesh_wire_shape_never_shaped` 409; no bytes. B counters `blob_wire_store_unavailable 10, mesh_shape_started 2`. 52 s |
| `a_shaped_only_pair_ends_every_file_by_name` | shaped_only / shaped_only | **pass**: each node's 3,000 B upload → 409 placeholder (≈35 µs), 100 KiB → 413 `mesh_shape_file_too_large` (≈1 ms). 17 s. (After the test returns, persist logs `blocking task cancelled by runtime shutdown` at `host/rt.rs:322` as the test's runtime drops; the test had passed; seen in earlier revs' multi-node tests too) |

Before the 16 KiB / rows-only ruling (commit c27497c9's test run), the same shaped_only
pull of a 3,000 B file with no server check waited 60 s and ended `blob_no_candidate_holder`
(409) with B counters `blob_pull_rewant_silence 2, blob_pull_silent_retired 1,
blob_wire_candidate_in_audience 2, blob_wire_candidate_scan 2, blob_wire_store_unavailable
12, mesh_shape_started 1, mesh_wire_shape_never_shaped 5`.

Two readings for EDGE from the counters: `mesh_wire_shape_never_shaped` counts on B in the
offering pair (two offering nodes may not shape their link at all), and
`blob_wire_store_unavailable` counts on both ends in every case (edge's blob wire reports
the store unavailable while persist holds the bytes: `put_file` read back locally).

## 5. Part B: release-gate proofs on v62/47

### 5.1 New tests

| test | what it proves | result |
|---|---|---|
| `signed_row_integrity_v62::every_row_the_server_signs_verifies_and_a_tampered_copy_is_refused` | on a claimed node (`rooms_support`): the node's and the person's `key:record`, both voices of the owner binding, a public room's message, reply, reaction, inline file and `file:v1` row, the agent's deferral request, the owner's approved response and two amendment links (13 statements) are each Valid under `verify_row_statement` (the reader persist's door runs) with the key the held `key:record` of their `kid` carries (`thumbprint == kid`); a copy with `asserted_at` moved under the original signature, and one with a signature byte flipped, read Invalid and persist's `ingest::put_statement` refuses each (`key_not_valid` for key records, `bad_signature` for the rest) | pass |
| `kex_hybrid_v62::the_nodes_kex_is_hybrid_and_fails_closed_and_the_device_carries_its_binding_key` | a mesh started by `MeshRuntime::start` publishes a route whose `transit_xwing_pubkey` is 1216 B (ML-KEM-768 1184 + X25519 32) and equals the public half of `<identity>/transit.xwing.seed` (edge custody); an X-Wing encapsulation to it decapsulates with the node's static key to the same secret; a change in the ML-KEM part or the X25519 part of the ciphertext yields a different secret, and a key with either half replaced reaches no shared secret; the person's device occurrence (`ensure_device_occurrence`, read back by `ask::seats::devices_of`) carries `room_binding_xwing_pubkey`, 1216 B, a valid X-Wing key | pass |
| `identity_is_derived_v62::a_key_id_is_derived_from_its_key_and_a_claimed_one_is_refused` | the node's id and the minted person's id are `urn:ietf:params:oauth:ckt:sha-256:` + the RFC 9679 thumbprint of their composite keys; each held `key:record`'s `sub` is its own key's thumbprint; a node-signed row whose `iss` claims the person reads `Invalid(KidNotOfIss)`, one whose `kid` and `iss` claim the person reads `Invalid(BadSignature)`; the same construction with the honest kid and iss reads Valid. Persist's door refuses the claimed `kid` (`bad_signature`) and HOLDS the claimed `iss` (`Pending`; `row_state` `Held`, reason `key_not_yet_of_iss`), which never concludes; the test asserts it is not concluded | pass |
| `every_route_answers::every_registered_route_answers_on_a_fresh_unclaimed_node` | §4.1 | pass |

What the KEX test does not run: edge's full `CTKX` v2 link handshake (`mesh::handshake`)
needs a `rand` 0.8 RNG this crate does not depend on. The handshake's KEM is the X-Wing key
proved here.

On the claimed `iss`: persist holding it is persist's design (a roster could still make
the node's key the person's), not a refusal. It is recorded here so the rung's wording
("refused") is read as "refused by the reader, never concluded by the door". Question for
PERSIST: should a statement whose `iss` is not the holder of `kid` and for which no
roster row is pending be refused at the door?

### 5.2 Rungs

`tests/release_gates/ladder.rs`: the three rungs' `proofs` now name the tests above (the 0.5
files they named, `federation_session_kex.rs`, `revoked_after_enforcement.rs`,
`equivocation.rs`, `federation_key_id.rs`, are deleted; `occurrence_kex_e2e.rs` is a 0.5
test over edge's deleted `federation_session` / `replication` and is dropped from the KEX
rung because it cannot build on edge 47). `identity-derived` kept `self_identity_fold.rs`
beside the new test at 189f72c7 — **corrected in 54687587**: `self_identity_fold.rs` does not build on
0.6 (it imports `admin_ops`, `memory_api`, `mesh_config_surface`, deleted in rev1), so it is
no longer named; the rung's one proof is `identity_is_derived_v62`. The `preserves` text of `signed-row-integrity` and `kex` now states
what the 0.6 proof proves: the 0.5 revocation-bound and equivocation arms are persist 62's
and are not re-proven by the server.

`release_gates` (37 pass, 2 fail, 4 ignored by design):

| rung | rev 15 | rev 16 |
|---|---|---|
| `planes::gate_signed_row_integrity` | FAIL | **pass** |
| `planes::gate_kex_hybrid_and_occurrence` | FAIL | **pass** |
| `planes::gate_identity_is_derived_never_claimed` | FAIL | **pass** |
| `planes::gate_erasure_noise_floor` | FAIL | FAIL: "erasure returns in persist 62.x; proof follows (persist 62 answers erasure Unsupported: the server's `erasure_not_in_62`)", then the rung's own message |
| `ladder::gate0_the_unproven_gaps_are_still_gaps` | FAIL | FAIL: `[erasure-noise-floor] tests/noise_floor.rs is GONE ... — erasure returns in persist 62.x; proof follows (...)` |
| the other 34 | pass | pass |

The gates check that a proof is present and armed; the three proofs were also run and pass
(§5.1).

## 6. Other tests run

| test | result |
|---|---|
| `egress_scrub` | 3/3 pass (the `scrub_batch` port) |
| `egress_scrub_python_door` | 4 pass, 1 FAIL: `no_relay_path_reaches_persist_through_python` reads `crates/ciris-lens-core/src/role`, deleted in 0.6 rev1; pre-existing, not touched. Owner: SERVER (retire the test) |
| `loop_cadence_gate` | 4/4 pass (the floor moved from 5 loops to 4) |
| `every_route_answers` | 1/1 pass (201 routes; rerun after every change below) |
| `owner_login_v62` | 1/1 pass |
| `claimed_node_restarts` | 1/1 pass |
| `files_shaped_v62` | 3/3 pass (one of them an expected fail, §4.6) |
| `self_identity_fold` | does not build on 0.6 (pre-existing; dropped from the identity rung) |

`release_gates` was rerun after the last ladder edit: 37 pass, the same 2 fail (§5.2), 4
ignored by design. All built through the build scheduler (`GRACE_SCHED_OWNER=cirisserver`, critical,
`CARGO_BUILD_JOBS=2`), test binaries run with `--test-threads=1`.

## 7. Wheel and binary

Built from `9091367d` (the code of this rev; this file adds only docs) through the build
scheduler: the binary `cargo build --release --offline --bin ciris-server` (299 s, memory
peak 6.03 GB), the wheel `maturin build --release --strip --offline --auditwheel skip -i
python3` with `[tool.maturin]` features (`extension-module`; 312 s, peak 6.88 GB). Each
replaced the earlier rev 16 copy at the same path; nothing else in the directory was
touched. Checksums are also in `/tmp/claude-1000/ciris06-wheel/SHA256SUMS.rev16`.

| | path | sha256 | size |
|---|---|---|---|
| release wheel | `/tmp/claude-1000/ciris06-wheel/ciris_server-0.5.255-cp310-abi3-linux_x86_64.whl` | `49d0c142b4dbf2cf6bdb8f1bdcc0586808ff894210e1db5ed7f02cd335fb24e5` | 33,251,653 |
| release binary | `/tmp/claude-1000/ciris06-wheel/bin/ciris-server` | `f17d8cd5ea78df04b0d5b3363d82f7fb1794e3485c9de40bd3a46ab22ea2314f` | 74,076,008 |

Smoke, fresh venv, `pip install --no-deps`, `python -I`: `tests/python_module_smoke.py`
**SMOKE OK** (`smoke_rel_module.txt` beside the wheel: `_test_anchor` False; the
`resolve_bearer` refusals, `egress_scrub` at detailed / full_traces / malformed,
`consent_disclosure`, `--help` / `--version` exit 0, a fresh `--home` answers `/health` in
about 1 s and stops cleanly on SIGTERM, exit -15) and `harness/traces_pairing/smoke_traces.py`
**SMOKE OK**. The binary, by hand on a fresh home: `/v1/setup/options`
`files_max_bytes = {off: null, offering: null, shaped_only: 0}`; `identity create` in the
node's home, `claim --claim-pin-file -` (PIN on stdin) → claim accepted; `login` →
`SYSTEM_ADMIN`, `expires_in 86400`; the start log reads `mesh started (edge 47) ...
announced=true shaping=none (no first-run choice; no shaper) relay="default"
anonymous=false`.

The wheel is about 4.7 MB larger than rev 15's (28.6 MB): `egress_scrub` now reaches
persist's scrub pipeline, which the rev1 `todo!` left out of the link (not measured further).

The test-anchor wheel was not rebuilt this rev (rev 15's is unchanged at
`/tmp/claude-1000/ciris06-wheel/test-anchor/`); the positive `resolve_bearer` path in the
smoke's test-anchor block is therefore not run on a rev 16 wheel. The owner-session path is
covered by `owner_login_v62` and `claimed_node_restarts`.

## 8. What is left

- AGENT: catch `PermissionError` from `resolve_bearer` as a 401 (§3.1).
- EDGE: 47.0.1's bulk sender (the offering-pair file leg, §4.6) and the shaper's blob-frame
  refusal string: DONE in rev 17, it already exists as `mesh_wire_shape_never_shaped`
  (edge src/mesh/wire/shaper.rs:119); `/v1/federation/peers/{id}/sas` is retired (rev 17).
- CC / PERSIST: the row form that carries a small file to a shaped_only node.
- SERVER: the 14 routes still answering `server.not_in_0_6` (§4.1); a route sweep of a
  claimed node and of POST routes; the remaining 214 rev1 `todo!`s; consent-grant producers
  (§3.3); a 62 release watch (§4.2); the boot one-shots on `owner_of` (§4.2); retire
  `egress_scrub_python_door::no_relay_path_reaches_persist_through_python`.
- PERSIST: an `owner→nodes` read (`nodes_owned_by`); the claimed-`iss` question (§5.1);
  erasure (the erasure rung and gate0 stay red until it returns and a proof is written).
- Rev 15's P1–P4, E1/E2, C1 are unchanged.
