# Server 0.6: the agent's traces on the node's own store

Status: implemented on `feat/0.6-traces` (local path). Federated upload is not built.

## 1. What was restored, and from where

0.5 carried the trace path in the in-tree crate `crates/ciris-lens-core` (main). It
captured component events, sealed them, attached an Ed25519 + ML-DSA-65 bound-hybrid
signature to the trace itself, and stored them with `Engine::receive_and_persist`.
0.6 deleted the crate and the server's trace routes. This branch restores what an agent
needs on its own node. It does not bring the crate back. It folds the needed parts into
`src/traces/`, because almost all of lens-core (scoring, detectors, relay, node mode,
cohorts, the bound-hybrid seal) is either out of scope or is now done by persist v62.

| 0.6 file | restored from (main) | what it does |
|---|---|---|
| `src/traces/capture.rs` | `crates/ciris-lens-core/src/capture/event.rs`, `capture/partial.rs`, the config-fallback consent of `capture/py_engine.rs` | the closed 15-event taxonomy and its component types; assembly keyed by `thought_id`; `attempt_index` injected into `data`; `ACTION_RESULT` seals; `trace_id = thought_id`; no consent timestamp → `consent_blocked/no_consent`; `orphan_sweep` |
| `src/traces/seal.rs` | `capture/seal.rs` (replaced), `ingest_guard.rs` (mock refusal), the `local_copy_dir` tee | the seal is persist's own producer, `ciris_persist::ingest::seal_trace_row`; the batch persist's door reads (`statement` + `trace_blob`); the mock-LLM refusal `trace_mock_llm_refused` after the tee |
| `src/traces/store.rs` | `capture/client.rs` (persist step) | the batch through `Engine::receive_and_persist`; the local reads: the `trace:complete:v1` rows an agent signed, and a blob's bytes as stored |
| `src/traces/legacy.rs` | `capture/seal.rs` `build_canonical_envelope`, `strip_empty`, `verify_trace_signature` | a pure verifier for the 0.5 form (3.0.0 / 3.1.x, signature on the trace) |
| `src/traces/routes.rs` | (new; the 0.5 lens read API was a different product) | `GET /v1/traces`, `GET /v1/traces/{trace_id}`, owner session only |
| `src/traces/py.rs` | `crates/ciris-lens-core/src/ffi/pyo3.rs` `LensClient` | `ciris_server.LensClient` with the 0.5 constructor and `capture_event` / `orphan_sweep`; `list_traces`, `read_trace`, `trace_capabilities`, `verify_trace_v3`, `import_traces` |

### The pipeline

1. **Capture.** `LensClient.capture_event(component)` → `TraceCapture::prepare`
   (in memory; an in-flight trace is lost on restart, as in 0.5).
2. **Stamp.** On `ACTION_RESULT` the trace becomes persist's `CompleteTrace` JSON:
   `trace_level` (the events' level, else the client's), `trace_schema_version` (§2),
   and `deployment_profile` **passed through unchanged** from the constructor. The server
   writes no member inside any component's `data` except `attempt_index`, as 0.5 did.
3. **Scrub, canonicalize, sign.** `ciris_persist::ingest::seal_trace_row(signer, trace,
   level)`. This is persist's scrubber at the trace level, then RFC 8785 JCS of the scrubbed
   trace with no signature member (the blob), then the `trace:complete:v1` row over the
   blob's SHA-256 (`manifest.content_hash`, `evidence_refs`). The row is signed once by the
   open Engine's composite key. On an agent install that key is the AGENT's. persist's door
   refuses any other signer kind (`trace_signer_not_agent`, tested), so the agent never
   signs as the node.
4. **Store.** The batch `{events: [{event_type: complete_trace, trace_level, statement,
   trace_blob}], batch_timestamp, consent_timestamp, trace_level, trace_schema_version}`
   goes through `Engine::receive_and_persist` (full verify). Then persist's statement door
   checks the binding, the signer's key record and its kind, stores the blob on the blob
   plane, and projects `trace_events`. When the caller passed `engine=` (the agent passes
   its Engine, or `MockLocalOnlyEngine` under the mock LLM), the store step is that
   object's Python `receive_and_persist`, exactly as in 0.5. A mock trace therefore still
   never enters the store.
5. **Read.** `edition2_statements_about("trace:.form:.version", <agent>)`, decoded with
   `ask::rows::decode_statement`, gives `trace_id`, the signer, `asserted_at`, the blob
   digest, `byte_len` and `component_count`. The blob is read from the blob plane by its
   digest, as stored.

## 2. Schema version

There are two version members (the agent's ruling, 2026-12-01):

- `trace_schema_version` is the canonicalization epoch the substrate stamps at seal.
  Major ≥ 3 selects JCS. Shipped values: 3.0.0 (lens-core 1.x), then 3.1.0 / 3.1.1 (the
  LLM_CALL `context_manifest`, then its `facts`). persist v62.0 admits exactly
  `2.7.0, 2.7.9, 2.7.legacy, 3.0.0, 3.1.0, 3.1.1` at its batch door.
- `deployment_profile.trace_format_version` is persist's closed-schema gate key
  (`schema/trace_format.rs`). With it absent, a trace's `data` is open and stored
  verbatim. With it present, the whole trace must validate against that format's vendored
  schema, and `data` is closed per event and level.

**What the contract requires for new optional members.** The PUBLIC_SCHEMA_CONTRACT and
persist's own precedent (3.1.0 added `context_manifest`, 3.1.1 added its `facts`, each a
JCS-epoch label on 3.0.0's path) treat new optional `data` members as a minor bump. The
signed bytes already cover all of `data` under JCS, so verification of earlier traces is
unaffected. The decided numbers: the agent declares `trace_format_version` **"3.2.0"**
(its 3.1.1 file + E1–E5). The server stamps `trace_schema_version` **"3.2.0"** for those
traces.

**What is implemented.** One function chooses the stamp (`traces::trace_schema_version`):
`"3.2.0"` when `ciris_persist::schema::SUPPORTED_VERSIONS` contains it, otherwise
`"3.1.1"`. On persist v62.0.0 it stamps 3.1.1. It moves to 3.2.0 with the persist pin and
needs no server change. `LensClient(trace_schema_version=...)` keeps the 0.5 override.
A label persist does not admit is a `ValueError` at construction. 3.0.0 / 3.1.x traces
keep verifying: the new-form ones through persist's door, and the 0.5-form ones through
`legacy::verify_hybrid` (§4).

`trace_capabilities()` reports the stamp, the labels persist admits and the formats
persist has vendored. A producer decides from it whether to declare 3.2.0.

## 3. How persist v62 stores a trace, and the persist asks

**The form.** A trace is a BLOB (the JCS bytes of the scrubbed trace, no signature
member) named by its `trace:complete:v1` ROW: one COSE_Sign1 composite statement, family
`trace:.form:.version`, row type `scores`, `iss = sub = author =` the agent. The trace
blob sits in the blob plane and `trace_events` is projected from it in the row's own
write. The earlier form (a signature on the trace) is refused `earlier_form_object`, both
by `receive_and_persist` and by `Engine.verify_trace`.

**Does it admit unknown optional members in `data`?** Yes, while no format is declared:
`check_trace_row_members` compares only row members (trace_id, agent_id_hash,
asserted_at, cohort, component_count, run_kind), and `TraceComponent.data` is a free map.
With a declared format, `check_trace_format` validates against the vendored schema.

Refusals and limits found on v62.0.0 (`ba3b1580`), each with the smallest ask:

| # | what | exact refusal / behaviour | ask (persist 62.0.1, as coordinated) |
|---|---|---|---|
| P0 | **every** row-form trace store | `store_not_implemented`: "store: not implemented: store_trace_blob: this backend has no blob plane". No backend overrides `Backend::store_trace_blob` at ba3b1580 (v61.4.2 had sqlite/postgres impls, persist `release/v62` HEAD d11ada06 has them again, tag v62.0.1 does not) | the sqlite + postgres `store_trace_blob` impls in the release server 0.6 ships on (asked for 62.0.2). Nothing on the node can be stored or read back until then; the server does not stub the blob plane |
| P1 | a batch stamped `trace_schema_version` "3.2.0" | `schema_unsupported_version` (`unsupported trace_schema_version: "3.2.0"; supported = ["2.7.0", "2.7.9", "2.7.legacy", "3.0.0", "3.1.0", "3.1.1"]`) at `BatchEnvelope::from_json` | add "3.2.0" to `SUPPORTED_VERSIONS` as a JCS-epoch label on 3.0.0's path (in persist v62.0.1's gate) |
| P2 | a trace declaring `trace_format_version` "3.2.0" | `schema_unsupported_trace_format` (`unsupported trace_format_version: "3.2.0"; vendored = ["2.8.0"]`) | vendor the agent's `trace_format_v3_2_0.json` (sha256 `18fcbfa246754220bcb5c436ca39421822402c1f1683551deb41e6fdba93d2ca`, CIRISAgent@2f218576) plus the run_kind arm (persist v62.0.2) |
| P3 | detailed / full_traces scrub rewrites hex digests | not a refusal: the regex pass runs on every string and `year_identifier` replaces a whole 64-hex digest with `[IDENTIFIER]` when a 4-digit run in 1700–2023 sits beside a hex letter. Measured on persist's real `scrub_trace` (`persist_scrub_rewrites_hex_digests_witness`): 5,158 / 20,000 = 25.79% of sha256 hex digests. A Python mirror of the regex over 200,000 samples gives 25.86% of sha256 hex and 6.65% of uuid4 | exempt exact 64-hex digests (and canonical UUIDs) from the regex sweep: in persist v62.0.1's gate (persist witness `tests/scrub_digests.rs`). Until the pin moves, every digest member (E1–E4, and the shipping `policy_sha256` / draft digests) is broken by construction at detailed |
| P4 | a `self` / `family` cohort trace | `Engine::seal_trace_as` → `trace_sealing_unsupported` ("not supported in v62.0") | (known limit) traces store at the default `federation` cohort, as in 0.5 |
| P5 | `full_traces` | `seal_trace_row` → `scrub_ner_not_configured` (this build has no `scrub-ner`) | (known limit) full_traces sealing needs persist's NER feature in the wheel |

The server does not work around any of these. No digest hold-out, no relabel, no strip.

Regex (persist `src/pipeline/scrub/regex.rs`):

    \b(?:\w{0,40}[\p{L}_]\w{0,40}(?:1[7-9]\d{2}|20[0-1]\d|202[0-3])\w{0,40}
       |\w{0,40}(?:1[7-9]\d{2}|20[0-1]\d|202[0-3])\w{0,40}[\p{L}_]\w{0,40})\b

Examples rewritten to `[IDENTIFIER]`:
`1edea46dd1da044c522226354bb26e9cfa9d61090c176824f78ce216e070cdff` (…a11715bd…),
`60eb83e03e68471a30276c1a73db53d33189ddf964bd5e7a11715bd868a0f989`,
`48e0cc917b63f93c81666d2653b517659c6211335ea15837dc36472e6fa37526`.

## 4. The 0.5 form still verifies

persist v62 deleted the bound-hybrid verify. `src/traces/legacy.rs` keeps it as a pure
reader. It builds lens-core 0.5's canonical envelope from the wire JSON: nine members
plus `deployment_profile` when present, and each component `{agent_id_hash,
component_type, data, event_type, timestamp}` through `strip_empty`. It canonicalizes
with the canonicalizer persist's epoch gate selects for the signed version (major ≥ 3:
JCS). It then checks Ed25519 over the bytes and ML-DSA-65 over `bytes ‖ ed25519_sig`
under the trace's `pubkey_ml_dsa_65`. Python: `verify_trace_v3(trace, ed25519_pubkey=None)`.
With no key given, it uses the held key record for `signature_key_id`. Such a trace
verifies but is not admitted to a v62 store (`earlier_form_object`).

Caveat: no signed 0.5 trace exists in this repo or in persist to use as a golden vector.
The test pins the canonical bytes to a hand-written JCS string of lens-core 0.5's
envelope and signs it with test keys. A real exported 0.5 trace would be a stronger
fixture.

## 5. Ratchet's members (E1–E5)

Source: RATCHET `d7de910` `experiments/claims_registry/m4_battery/ctxflow/TRACE_ENHANCEMENTS.md`,
with Ratchet's 12-01 corrections:

| | member | event | level |
|---|---|---|---|
| E1 | `effect_refs[] {kind, id, content_sha256?, delivered_suffix_sha256?}` | ACTION_RESULT | D |
| E2 | `selected_action_sha256` | ASPDMA_RESULT | D |
| E2 | `final_action_sha256` | VERB_SECOND_PASS_RESULT | D |
| E2 | `judged_action_sha256`, `final_action_sha256` (no `judged_text_sha256`: the conscience LLM_CALL `draft` segment already carries it) | CONSCIENCE_RESULT | D |
| E2 | `executed_action_sha256` | ACTION_RESULT | D |
| E3 | `runtime_instance_id`, `identity_profile_sha256` | THOUGHT_START | D |
| E3 | `identity_profile_status` (closed token) | THOUGHT_START | G |
| E3 | `boot_index` (deferred: accepted if present, not tested) | THOUGHT_START | — |
| E4 | `authz.{approved_sha256, text_sha256, text_span}` for grant kind `amendment` | LLM_CALL `context_manifest.segments[]` | D |
| E5 | `parameter_sources` (`derived_fields` is OUT of 3.2.0 by the agent's decision) | ACTION_RESULT | D |

Digests are SHA-256 lowercase hex over JCS; an action digest is over
`{"action": <verb lowercase>, "parameters": model_dump(mode="json")}`.

**Who does what.** The agent emits the members and applies the per-level egress rule.
Stripping below a member's level is the agent's filter, and once 3.2.0 is declared and
vendored, persist's closed schema refuses an out-of-level member. The server carries
`data` verbatim. It neither adds nor strips a member (tested: a detailed member in a
generic trace is stored as given). Building a second copy of the egress rule in the
server was rejected as a drift risk.

**The format declaration.** `deployment_profile` is passed through unchanged and is
closed at seven members in the 3.2.0 format: the six FSD §3.2 members plus
`trace_format_version`. The server adds nothing to it (tested byte-identical in the
sealed blob), and `run_kind` stays in each component's `data` only. The agent declares
`trace_format_version` "3.2.0" when `ciris_server.persist_version` (a plain "62.0.0"-style
string, checked) is >= 62.0.2. Until then the members ride undeclared (open data), which
persist 62.0.0 admits. The agent's generated `trace_format_v3_2_0.json` (sha256
`18fcbfa2…`) is the schema fixture (§8). The server keeps no copy of it: the agent owns the
format and persist vendors it.

## 6. The Python surface (`ciris_server`)

- `LensClient(consent_timestamp, trace_level, engine=None, trace_schema_version=None,
  deployment_profile=None, consent_attesting_key_id=None, local_copy_dir=None,
  deployment_region=None, deployment_type=None, agent_role=None, agent_template=None,
  share_location=False, user_location=None, user_timezone=None, user_latitude=None,
  user_longitude=None)`. These are the 0.5 names. The default for `trace_schema_version`
  is now the server's stamp, where 0.5's default was "3.0.0". `consent_attesting_key_id`
  and the correlation fields are accepted and not used: correlation metadata was unsigned
  batch metadata for the federation lens.
  - `capture_event(component: dict) -> dict` returns the 0.5 outcomes: `opened`,
    `appended`, `rejected`, `consent_blocked`, and `sealed_and_persisted` with
    `trace_id`, `trace_events_inserted` and `signatures_verified`. A refusal raises
    `RuntimeError("capture_event: <token>: <detail>")`.
  - `orphan_sweep(max_age_secs=3600) -> int`; `active_count() -> int`;
    `trace_schema_version` (property).
- `list_traces(agent=None) -> [dict]`, `read_trace(trace_id, agent=None) -> dict | None`
  (`trace_blob` bytes as stored, `trace` parsed). The default `agent` is the open Engine's
  own identity.
- `trace_capabilities() -> dict`; `verify_trace_v3(trace, ed25519_pubkey=None) -> bool`.
- `import_traces(dump_dir)` raises `NotImplementedError`. 0.5's legacy-dump importer
  wrote the earlier form.

HTTP: `GET /v1/traces[?agent=]` and `GET /v1/traces/{trace_id}[?agent=]`. Both use the
drive's owner gate (`drive_auth::owner_session`): a bearer that resolves, not delegated,
SystemAdmin + FullAccess, on a node with an owner binding. A missing or failed session
gets 403 `traces.owner_session_required`, and an unknown trace gets 404.

## 7. Tests

Pinned substrate: persist v62.0.0 `ba3b1580`, edge `80bab6d9`, verify v23.9.0. The
commands go through `~/CIRISGrace/bin/cargo_guard.sh` with this branch's own target dir.

`cargo test --test traces_local -- --test-threads=1`: **26 passed, 0 failed.**
"xfail" below means `#[should_panic(expected = <reason>)]`: the test passes only by
panicking for that reason. It starts failing when the pin moves and the reason goes away,
and at that point the attribute comes off.

| test | what it shows | result on 62.0.0 |
|---|---|---|
| `a_trace_is_captured_and_sealed_under_the_agent_key` | capture → persist `seal_trace_row`; the row binds the blob (`check_trace_row_shape`), `iss` = the agent; stamp 3.1.1; no signature member in the blob | pass |
| `a_node_key_cannot_sign_a_trace` | a `node` key's row → `trace_signer_not_agent` | pass |
| `a_mock_llm_trace_is_not_stored` | `trace_mock_llm_refused` after the tee (`lens-batch-00000000.json`); nothing listed | pass |
| `e1_effect_refs_carried_at_detailed` | E1 kinds and ids in the sealed blob at detailed | pass |
| `e2_stage_digests_carried_at_detailed` | E2's five members present; no `judged_text_sha256` added | pass |
| `e3_boot_identity_carried_at_their_levels` | `identity_profile_status` at generic; `runtime_instance_id` and `identity_profile_sha256` at detailed | pass |
| `e4_amendment_commitment_carried_at_detailed` | E4 `authz` grant and `text_span` verbatim | pass |
| `e5_action_provenance_carried_at_detailed` | E5 `parameter_sources` verbatim | pass |
| `the_server_neither_adds_nor_strips_members` | a generic trace's `data` sealed as given, with only 0.5's touches (+ `attempt_index`, empty members dropped) | pass |
| `capture_assembles_and_seals_on_action_result_with_attempt_indexes` | the assembler: open / append / reject / seal; per-(thought, event) `attempt_index`; bare event type | pass |
| `capture_strips_empty_members_as_0_5_did_and_writes_task_id_null_when_absent` | 0.5's `strip_empty` per component; `task_id: null` | pass |
| `capture_without_consent_blocks_the_seal` | no consent timestamp → `consent_blocked/no_consent` | pass |
| `capture_orphan_sweep_drops_stale_in_flight_traces` | `orphan_sweep` | pass |
| `capture_the_stamp_follows_persists_supported_versions` | the stamp rule | pass |
| `a_seven_member_deployment_profile_passes_through_unchanged` | 7-member profile byte-identical (JCS) in the blob; no top-level `run_kind` | pass |
| `a_3_2_0_stamp_follows_persist` | a "3.2.0" batch → `schema_unsupported_version` (admitted once persist lists it) | pass |
| `a_declared_3_2_0_format_follows_persist` | declared format 3.2.0 → `schema_unsupported_trace_format` (vendored = ["2.8.0"]) | pass |
| `a_0_5_trace_still_verifies` | 3.0.0 and 3.1.1 0.5-form traces: canonical bytes equal a hand-written JCS of lens-core 0.5's envelope; the bound hybrid verifies; a changed byte fails | pass |
| `persist_scrub_rewrites_hex_digests_witness` | persist's real `scrub_trace` (detailed) over 20,000 sha256 hex: **5,158 rewritten (25.79%)**; generic is a pass-through | pass (witness) |
| `e1_effect_ref_digests_survive_detailed` | E1 digests at detailed over 32 traces | xfail "persist scrub rewrites digests (year_identifier)" |
| `e2_stage_digests_survive_detailed` | E2 digests, 32 traces | xfail (same) |
| `e3_identity_profile_digest_survives_detailed` | E3 digest, 32 traces | xfail (same) |
| `e4_amendment_digests_survive_detailed` | E4 digests, 32 traces | xfail (same) |
| `a_trace_is_captured_signed_stored_and_read_back` | stored, listed, read back byte-identical; the one-call Rust path | xfail "persist 62.0.0 lacks store_trace_blob impl" |
| `every_e_member_is_stored_and_read_back_byte_identical` | E1–E5 in one detailed trace through the door and back | xfail (same) |
| `the_owner_reads_the_agents_traces_over_the_route` | no bearer → 403 `traces.owner_session_required`; bad bearer → 403; the owner's session → 200 `[]` (all before the store); then the store and the byte-identical read over the route | xfail (same), after the gate checks pass |

Library unit tests: **not run**. This branch's lib test target does not compile on the base
commit (`src/vocabulary_surface.rs:144`: `delegation_scope::ALL` is gone). The assembler's
unit tests therefore live in `tests/traces_local.rs` (`capture_*`, above).

Python, fresh venv, `python -I` (`harness/traces_pairing/smoke_traces.py`; output in
`/tmp/claude-1000/ciris06-wheel/traces/smoke_output.txt`): **SMOKE OK**. It checks that all
six names are on `ciris_server`, `persist_version` is "62.0.0", and `trace_capabilities()`
reports stamp 3.1.1 with vendored formats ["2.8.0"]. It opens an Engine the way the agent
does and registers its key as `agent`. The store refuses `store_not_implemented` (P0).
With `engine=` a no-op host, the client returns `sealed_and_persisted` and its tee file
equals what the host received, with E members in the blob. A rejected event and the
no-consent `consent_blocked` behave as in 0.5. `list_traces()` is `[]` and `read_trace()`
is `None`. `verify_trace_v3` accepts a 3.0.0 trace signed with `ciris_server.sign`, both
with an explicit key and with the held key record, and rejects a changed one.
`import_traces` raises `NotImplementedError`, and an unsupported stamp raises `ValueError`.

Not run: a `SPLIT_HOME=fold` run, a full agent run (§8), and anything that needs the
store on 62.0.0.

## 8. The pairing with CIRISAgent `trace/action-chain-320`

**It used the agent's own builders and fixtures in process, not a full agent run.** The
agent at `1fe3d2ef` cannot boot on the 0.6 module. `persistence/_substrate.py:27` imports
`ciris_server.edge`, which 0.6's thin module does not have (by agreement, and not
shimmed), and `ciris_engine/__init__` reaches that import. A first full QA-runner attempt
silently loaded the installed 0.5.254 wheel and wrote 0.5-form batches. Those were
discarded. The pairing therefore runs in two processes (`harness/traces_pairing/`):

- A (agent side): `AccordMetricsService._build_component` (the agent's extraction,
  egress filter and `run_kind`) and `_build_deployment_profile` (with
  `CIRIS_ACCORD_METRICS_DECLARE_TRACE_FORMAT=1` under the mock-LLM latch), plus
  `action_chain`, `action_sha256` and `_amendment_authz` for the E members. These run
  under an interpreter whose `ciris_server` is 0.5.254, only so `ciris_engine` imports.
  The builders never call the server.
- B (server side): those exact component dicts go into the 0.6 `LensClient` (fresh venv,
  this branch's wheel) with `trace_schema_version="3.2.0"` (the pairing-only override;
  62.0.0 admits no 3.2.0), a no-op store host with the agent's `MockLocalOnlyEngine`
  contract, and the tee.

Result (wheel `ed08ce62…`, commit `5f1af365`, with 0.5's `strip_empty` and `task_id`
null restored): `/tmp/claude-1000/trace-format-320/sealed_trace_feat06traces.json` (sha256
`6795e9ceb655a7105dccb1016ebca385b9b8cf78c23c4942013fb20c3c738132`; trace_id
`th_pairing_320`, detailed, 6 components, stamp 3.2.0, blob sha256 `da968ae8…`). The
profile has seven members (`trace_format_version` "3.2.0"), and `run_kind` "mock" is in
every component's data only. The blob carries none of the five signature members. E
members present: `effect_refs`, `selected_` / `final_` / `judged_` /
`executed_action_sha256`, `runtime_instance_id`, `identity_profile_sha256` / `_status`,
`parameter_sources`, and `authz.approved_sha256` / `text_sha256` / `text_span`. The 0.6
client then refused the trace `trace_mock_llm_refused` after the tee, as 0.5 did.

jsonschema (Draft 7) against the FINAL `trace_format_v3_2_0.json` (sha256
`e8fd5e95bc804e7502559fd027767da235c430b4ff0c3995a5d7e6c962d89f30`,
CIRISAgent@9628e806): **exactly 1 violation**,
`/components/0/data/identity_profile_sha256: '[IDENTIFIER]'`. That is persist 62.0.0's
scrub (P3), and 0 is expected on 62.0.1+. Earlier drafts: 18fcbfa2 gave 7 (6 × `data`
closed without `attempt_index`, an agent schema gap the agent fixed) and 6da746d3 gave 1.

### What the 0.6 substrate puts in a trace (every path)

There is one seal path. There are no retries, no orphan flush (`orphan_sweep` only
drops), no batch splitting (one trace per batch), no partial-trace emission and no level
filtering. LLM_CALL repeats differ only by `attempt_index`.

- **Into `data`**: only `attempt_index` (int ≥ 0, a per-(thought_id, event_type) counter),
  on every component, as 0.5 did. The other substrate touch is 0.5's `strip_empty`
  (null / "" / [] / {} members removed, recursively).
- **Component members**: `component_type` (from the closed event table), `event_type`
  (bare), `timestamp`, `agent_id_hash` (as sent). The agent's per-component `task_id`,
  `trace_level` and `conscience_guidance_mode` are not carried, as in 0.5.
- **Trace envelope (the blob)**: `trace_id` (= thought_id), `thought_id`, `task_id`
  (null when absent, as 0.5), `agent_id_hash`, `started_at`, `completed_at`,
  `trace_level`, `trace_schema_version`, `components`, `deployment_profile` (passed
  through; omitted when none). No signature member: persist strips them, refuses a blob
  carrying one, and the row statement is the only signature. 0.5's wire trace carried
  `signature`, `signature_key_id`, `signature_ml_dsa_65`, `pubkey_ml_dsa_65` and
  `pqc_key_id`.
- **Transforms**: persist's scrub rewrites string values at detailed / full_traces (P3),
  then JCS. No member is added.
- **Batch (not the trace)**: `{events: [{event_type, trace_level, statement, trace_blob}],
  batch_timestamp, consent_timestamp, trace_level, trace_schema_version}`. 0.5 also put
  `correlation_metadata` on the batch; 0.6 does not.

## 9. Wheel

`/tmp/claude-1000/ciris06-wheel/traces/ciris_server-0.5.255-cp310-abi3-linux_x86_64.whl`
(debug profile, `maturin build --compatibility linux`, built from `5f1af365`), sha256
`ed08ce6262ceece672cc161110a53804441358aa02dfce6d4d33faf7ca4785f8`. The crate version
string is still the branch's 0.5.255. The smoke script and its output
(`smoke_output.txt`: SMOKE OK) sit beside it.

## 10. What is left for federated upload

- The re-pin to persist 62.0.1 / 62.0.2 (P0–P3; the re-pin happens on
  `feat/0.6-v62-47`). After that, the `trace_schema_version()` rule stamps 3.2.0 by
  itself, the agent declares the format, and the `should_panic` tests flip to plain
  asserts (store/read-back and digest survival).
- Replication: the row is a federation-tier statement, so edge's replication of
  `trace:complete:v1` rows plus their blobs to a lens or canonical is the upload path.
  This is not wired or tested here. Consent is the config fallback only (no consent
  timestamp → `consent_blocked`), as in 0.5's cohabitation path.
- `self` / `family` sealed traces (P4), and full_traces with NER (P5).
- A full agent run once the agent runs on the 0.6 module, a `SPLIT_HOME=fold` witness,
  and a golden signed 0.5 trace fixture.
