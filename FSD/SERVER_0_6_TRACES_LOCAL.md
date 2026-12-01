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
| P1 | a batch stamped `trace_schema_version` "3.2.0" | `schema_unsupported_version` (got "3.2.0") at `BatchEnvelope::from_json` | add "3.2.0" to `SUPPORTED_VERSIONS` as a JCS-epoch label on 3.0.0's path |
| P2 | a trace declaring `trace_format_version` "3.2.0" | `schema_unsupported_trace_format` | vendor the agent's `trace_format_v3_2_0.json` (the agent generates it and sends its sha256), plus the run_kind arm |
| P3 | detailed / full_traces scrub rewrites hex digests | not a refusal: the regex pass runs on every string and `year_identifier` replaces a whole 64-hex digest with `[IDENTIFIER]` when a 4-digit run in 1700–2023 sits beside a hex letter. Measured on persist's real `scrub_trace`: see the test table (`persist_scrub_rewrites_hex_digests_witness`). Python mirror: 25.86% of sha256 hex, 6.65% of uuid4 | exempt values that are exactly 64 lowercase hex (or sit under a `*_sha256` key) from the regex sweep. Until then every digest member (E1–E4, and the shipping `policy_sha256` / draft digests) is broken by construction at detailed |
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
| E5 | `parameter_sources`, `derived_fields` | ACTION_RESULT | D |

Digests are SHA-256 lowercase hex over JCS; an action digest is over
`{"action": <verb lowercase>, "parameters": model_dump(mode="json")}`.

**Who does what.** The agent emits the members and applies the per-level egress rule.
Stripping below a member's level is the agent's filter, and once 3.2.0 is declared and
vendored, persist's closed schema refuses an out-of-level member. The server carries
`data` verbatim. It neither adds nor strips a member (tested: a detailed member in a
generic trace is stored as given). Building a second copy of the egress rule in the
server was rejected as a drift risk. Locally the members ride with **no declared format**
(open data) until P1 and P2 land. The 3.1.1 agent file stays the fixture until then.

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

See the table in the branch's final report (pass / fail / not run, with the commands).

## 8. What is left for federated upload

- persist 62.0.1 (P1–P3). Then stamp 3.2.0, declare the format, and flip the
  `should_panic` digest tests to plain asserts.
- Replication: the row is a federation-tier statement, so edge's replication of
  `trace:complete:v1` rows plus their blobs to a lens or canonical is the upload path.
  This is not wired or tested here. The 0.5 consent gate on the CEG grant
  (`consent:community_trust`) was the config fallback only, in both 0.5 and here.
- `self` / `family` sealed traces (P4), and full_traces with NER (P5).
- A `SPLIT_HOME=fold` witness with the real agent, and a golden 0.5 trace fixture.
