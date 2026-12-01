# Server 0.6 rev 15: the checkpoint on edge v47.0.0 / persist v62.0.2

Branch `feat/0.6-v62-47`. Rev 14 ended at `a9ee691c`. Nothing is tagged: server 0.6.0
releases later on edge 47.0.1 / persist 62.0.3.

## 1. Pins

| crate | rev 14 | rev 15 |
|---|---|---|
| ciris-edge | rev `80bab6d9` | `tag = "v47.0.0"` (`ad0b2103a9dd62837c7b17c29fbcca583e324948`) |
| ciris-persist | rev `ba3b1580` | `tag = "v62.0.2"` (`54d0c9abb6e6d0b26c36def3a41e148292887933`) |
| ciris-kernel (through persist only) | `c2528757` (0.6.0) | `kernel-v0.6.2` (`6f7222dd`) |
| CIRISVerify (verify-core, verify-ffi, crypto, keyring) | `tag = "v23.9.0"` | unchanged (`5deb3b44`) |

The lock holds exactly one `ciris-edge`, one `ciris-persist`, one `ciris-kernel`, and the
four CIRISVerify crates at the one tag. `cargo update -p ciris-persist -p ciris-edge`
changed 6 lock lines and nothing else. `tests/release_gates/substrate.rs` `TARGET_*`
moved in the same commit (verify v23.9.0, persist v62.0.2, edge v47.0.0).

Release gates at the pins: `substrate::gate_substrate_pins_at_target` and
`substrate::gate_no_substrate_rev_pin_at_release` **pass**, as do `gate_substrate_pins_move_together`
and the vocabulary rungs.

## 2. Commits

| commit | what |
|---|---|
| `7b318d2a` | the re-pin alone (Cargo.toml, Cargo.lock, the gate's TARGET_*) |
| `9417b946` | traces: the local path, the share path, stamp 3.2.0, the markers removed |
| `a8f10c1a` | `amendment_profile` |
| `b4cbc2ce` | the admitted-row hook on `FeedItem.family`; resignation closes keys |
| (this commit) | this file |

## 3. Traces on persist 62.0.2

Eric's ruling: scrub ONLY for traces re-stamped to federation level for sharing.

### 3.1 The local path (every captured trace)

`traces::store::keep_local` → `Engine::keep_trace_local(&trace_json) -> KeptLocal { events, llm_calls }`.
No scrub, no NER (full_traces is kept on a build without the NER model), no signed row,
never crosses to a peer. Federation scope only: `self` / `family` / `community` are refused
with the flat token `trace_local_scope_unsupported` (the refusal's kind; Python raises
`ValueError("trace_local_scope_unsupported: ...")`).

- `LensClient.capture_event` and `store::capture_and_store` keep the sealed trace through
  it. The tee (`local_copy_dir`, `lens-batch-NNNNNNNN.json`) now holds the trace JSON as
  emitted (it held the sealed batch). The mock-LLM refusal (`trace_mock_llm_refused`) stays
  after the tee.
- `engine=`: when the object passed is persist's own `Engine`, the open Engine's local door
  keeps the trace. Any other object (a wrapper such as the agent's `MockLocalOnlyEngine`)
  decides: its `keep_trace_local(trace_json)` is called when it has one; a wrapper without
  one stores nothing (`path: "host_declined"`, as `MockLocalOnlyEngine.receive_and_persist`
  stored nothing in 0.5). The batch door (`receive_and_persist`) is no longer called on
  capture.
- The outcome keeps its 0.5 name, `sealed_and_persisted`, with `trace_events_inserted`,
  `trace_llm_calls_inserted`, `signatures_verified: 0` and `path` (`local` | `host` | `host_declined`).
- Reads: `store::list_local(engine, agent_id_hash)` / `store::read_local(engine, trace_id)`
  over `Backend::fetch_trace_events_page`: per trace, `{event_type, attempt_index, timestamp,
  data}` per component in stored order; `data` is the component's `data` as kept. Python
  `list_traces(agent_id_hash=None)`, `read_trace(trace_id)`, `keep_trace_local(trace)`.
  HTTP `GET /v1/traces[?agent_id_hash=]` and `GET /v1/traces/{trace_id}` (owner gate
  unchanged) read the local traces. The `?agent=` parameter is gone: a locally kept trace
  has no signer, only its `agent_id_hash`.

### 3.2 The share path

`traces::share::share(engine, trace, consent_timestamp)`: `ingest::seal_trace_row(signer,
&trace, level)` (persist's scrub at the trace's level, JCS blob, the `trace:complete:v1` row
signed by the agent) then the batch door (`receive_and_persist`). Python
`seal_trace_for_sharing(trace) -> {statement, trace_blob}` (seal only, no store). The
row-form reads are `store::list_shared` / `store::read_shared` (renamed from
`list_traces` / `read_trace`).

**0.6 has no share trigger.** Nothing in the server calls `share` or
`seal_trace_for_sharing`. It is a function with tests and no automatic caller; when a
share trigger lands (an owner's or agent's act naming the trace), it calls `share` with the
kept trace.

### 3.3 The stamp

`traces::trace_schema_version()` chooses "3.2.0" when persist's `SUPPORTED_VERSIONS`
contains it, which 62.0.2 does: the stamp is **3.2.0** with no server change.
`trace_capabilities()` reports `vendored_trace_formats` including "3.2.0".

### 3.4 The expected-fail markers

All 7 `should_panic` markers are removed:

- the 3 store/read-back tests (`a_trace_is_captured_signed_stored_and_read_back`,
  `every_e_member_is_stored_and_read_back_byte_identical`,
  `the_owner_reads_the_agents_traces_over_the_route`) run the LOCAL path and pass: every
  component's `data` reads back JCS-byte-identical to what the agent emitted;
- the 4 digest-survival tests (E1–E4 over 32 traces each) run the SHARE path's scrub at
  detailed and pass: persist 62.0.2 leaves `*_sha256`, `runtime_instance_id`, `effect_refs`
  and `parameter_sources` untouched.

`persist_scrub_rewrites_hex_digests_witness` now asserts 0 of 20,000 sha256 digests
rewritten (62.0.0: 5,158).

New tests: `the_local_path_keeps_the_text_unscrubbed_at_every_level` (an e-mail address
and a name survive at generic, detailed and full_traces), `a_non_federation_scope_is_refused_locally`,
`a_shared_trace_is_scrubbed_and_signed_the_local_one_is_not` (the shared blob's e-mail is
scrubbed, its digest is not, the local copy is unchanged), `a_replay_keeps_no_llm_call_rows`
(RED, §6 P1).

### 3.5 The pairing rerun

`harness/traces_pairing/pairing_b_server.py` (rev 15), run in a fresh venv (`python -I`) on
the rev 15 release wheel (§7), over the agent side's existing output
`/tmp/claude-1000/trace-format-320/pairing_agent_components.json` (sha256 `59d361c1…`,
CIRISAgent's own builders, as rev 14 §8). The client refused the mock trace
`trace_mock_llm_refused` after the tee, as before; the tee holds the trace as emitted
(`th_pairing_320`, detailed, stamp 3.2.0, 6 components).

- **SHARE path at detailed**: `seal_trace_for_sharing(emitted)`, written as a lens batch to
  `/tmp/claude-1000/trace-format-320/sealed_trace_rev15_share.json` (sha256 `83798527…`,
  blob sha256 `40709d97…`). `validate_pairing.py` (jsonschema Draft 7) against the final
  `trace_format_v3_2_0.json` (sha256 `e8fd5e95bc804e7502559fd027767da235c430b4ff0c3995a5d7e6c962d89f30`):
  **0 violations**, "VALID against trace_format_v3_2_0.json" (output in
  `sealed_trace_rev15_share.validation.txt`). All 13 E members present. Rev 14 had 1
  (`identity_profile_sha256: '[IDENTIFIER]'`, the 62.0.0 scrub).
- **LOCAL path**: `keep_trace_local(emitted)` kept `{events: 6, llm_calls: 1}`;
  `read_trace("th_pairing_320")` returned 6 components, each `event_type` equal and each
  `data` byte-identical (canonical JSON) to the emitted trace: "LOCAL BYTE-IDENTICAL"
  (output in `/tmp/claude-1000/trace-format-320/pairing_rev15_b.txt`).

## 4. The admitted-row hook on `FeedItem.family`

`RoomsHost::on_admitted` now filters on `FeedItem.family` and acts per row:

- the key grant family (`family_of_dimension("key_grant:epoch:v1")`): installs the held grants
  of the room the grant names (`community`). A room the seat lane cannot present yet is kept
  in `grants_waiting` and retried on the next pass;
- the membership stage family (`family_of_dimension("membership:removal:v1")`): the row's
  held statement is read; when its dimension is `membership:removal:v1` or
  `membership:resignation:v1`, that room's keys close once the row has concluded (out of
  `pending_of`, its member off the roster). **A resignation concluded on another node now
  closes keys there too** (rev 14 S1).

The class filter (`FeedClass::Membership`) and the every-room rescan per pass are gone.
The first pass after a start keeps one sweep of every room (grants, and every held removal
and resignation).

**What `FeedItem.family` actually carries.** It is the row header's family id (label
-70002), the template form: `key_grant:.axis`, `membership:.stage`. Persist's doc comment
gives `key_grant:epoch:v1` and `membership:removal:v1` as examples; those are dimensions,
never the value. Every membership stage shares `membership:.stage`, so the family alone
does not tell a removal from a proposal: the hook reads the dimension from the held
statement (P2, §6).

Witness: `rooms_private_two_node_v62::a_removal_concludes_on_a_second_voice_and_the_epoch_turns`
step 11, "A closed on the replicated conclusion; A writes under epoch 2" (A did not voice).
A resignation concluded elsewhere has no test.

## 5. The amendment profile

`src/amendment_profile.rs`; Python `ciris_server.amendment_profile(agent_key_id=None)`
(default: the open Engine's own identity reference; a malformed id is `ValueError`). No HTTP
route: the agent reads its own profile in process.

It calls `ciris_kernel::amendment::profile(rows, agent, seats)` reached as
`ciris_persist::present::k5::amendment::profile` (persist re-exports kernel 0.6.2 as
`present::k5`). The rows are every held row that bears on the agent: its
`identity_amendment:v1` rows and every `deferral:response` about it
(`ask::reads::deferrals_of`), plus each row an amendment cites. Each row maps to the
kernel's `AmendmentRow` accessors per kernel `WIRE_MAP.md`: `id` the row id, `signer` the
`kid` as an identity reference, `subject` the CWT `sub`, `digest` `amendment_digest`,
`authorized_by` the one `refs.also.cites` (more than one: none, fail closed), `prev`
`refs.prev`, `approved` the approved dimension, `head` `refs.head`.

It returns exactly:

```
{"state": "anchored"|"unanchored"|"contested"|"undecided", "undecided_on": id|null,
 "chain": [ids base first], "digests": [hex d0..dn], "profile_sha256": hex|null,
 "rows": {id: {"answer": "counted"|"refused"|"waits"|"detached", "reason": token|null, "waits_on": id|null}}}
```

**`profile_sha256`** = SHA-256 over the deterministic encoding of `["CEG-profile/2", d0, ..., dn]`.
"Deterministic encoding" is CBOR's CDE (RFC 8949 §4.2.1), per the Constitution: CC 2.6.1.2
(`part_2_the_grammar.md` "Deterministic encoding and the omit rule") and CC 2.7.11
(`part_2_the_grammar.md` line 2023, "Profile"). Each `di` is a `hash-digest`, written
`[-16, digest]`: the Constitution's reference `formal/admission/digest_vectors.py`
("CEG-profile/2 a profile's digest: SHA-256 over CDE([...]); Each digest is written [-16,
digest]") and its known answers `digest_vectors.json` "profile" (CIRISConstitution
`233d1981`). Computed with Verify's `cde::ceg_digest(PROFILE_TAG, [cde::digest_value(d)...])`.
The test `the_profile_digest_matches_the_constitutions_known_answers` checks all three
vectors (`4b54dc7f…`, `cca8198f…`, `27ab8190…`). An empty chain has no digest (`null`): the
reference returns `None` for no links, and the kernel says the agent then runs its shipped
template, "not an empty chain's digest".

`KERNEL-PENDING(profile-digest)` in `src/agent_deferral.rs` is replaced by a pointer to
this module.

**What is missing to call `seat::deferral_seat_at` (persist).** `profile` is reachable;
the seat reading is not. `deferral_seat_at(c: &Concluded<'_, PRow>, law: &SeatLaw, spec,
head, agent, k, domain)` needs persist's concluded seat set, and persist 62.0.2 keeps every
piece that builds it private in `ask::seats`: `Seed`, `gather`, `present_rows`,
`present_for`, `lane_conclude`, `with_concluded`, `law()`. `Presented` is public but has no
public constructor. The smallest ask: a public
`ask::seats::deferral_seat_at(dir, head: &RowId, agent: &Key, attester: &Key, domain:
Option<&str>) -> Result<Option<DeferralSeat>, AskError>` (or a public `present_for` over a
seed of rows and keys). The server does not copy that code.

Until then (`PERSIST-PENDING(deferral-seat-at)`) the server gives the kernel a narrower
table (`HeldSeats`): the head must be held and concluded (`ask::seats::row_concluded`),
otherwise the amendment waits on the head; the attester is `Conferrer` when it is the
agent's one owner (`ask::seats::owner_reading`, which is the kernel's `Seats::owner`, but
read over the held set, not over the head's past); every other attester is `Unseated`.
Unscoped, handed and domain seats are not read, and licences are not read
(`unlicensed() = false`).

**A second gap (persist).** `ask::produce::deferral_response` writes no `refs.head`. The
kernel reads a response that names no head as unseated, so every amendment built from
persist 62.0.2's producers is `identity_amendment_unauthorized` (test `real_rows_on_a_node`,
and the test-anchor smoke). An anchored profile cannot be built from rows on a node yet.

Tests (`tests/amendment_profile.rs`, 8 passed). The kernel cases use rows mapped to the
accessors with a fixed seat table (conferrer `wa` at head `H`):

| test | result |
|---|---|
| `the_profile_digest_matches_the_constitutions_known_answers` | pass |
| `an_anchored_chain_of_two` | anchored, chain [A1, A2], digests [d1, d2], both counted: pass |
| `two_amendments_on_one_response_are_contested` | contested, both `profile_contested`, chain [], digest null: pass |
| `an_amendment_citing_a_rejection_is_unauthorized` | `identity_amendment_unauthorized`: pass |
| `a_digest_mismatch_is_refused` | `amendment_digest_mismatch`: pass |
| `an_unheld_prev_waits` | `waits`, `waits_on` = the prev: pass |
| `a_head_not_read_leaves_the_profile_undecided` | undecided on the head: pass |
| `real_rows_on_a_node` | real request / owner approval / base amendment: `identity_amendment_unauthorized`, unanchored (the `refs.head` gap): pass |

## 6. Tests on the tags

Every run went through the build scheduler (`GRACE_SCHED_OWNER=cirisserver`, critical,
`CARGO_BUILD_JOBS=2`), `--test-threads=1`, at the rev 15 tree (`b4cbc2ce` content).

| test | result |
|---|---|
| `claim_v62` | 2/2 pass |
| `self_key_record_v62` | 1/1 pass |
| `setup_first_run` | 10/10 pass |
| `mesh_two_node` | 1/1 pass |
| `rooms_public_v62` | 2/2 pass |
| `rooms_v62_rev9` | 6/6 pass (73 s) |
| `rooms_private_two_node_v62` (incl. the two 3-node cases, carry ON) | 4/4 pass (182 s) |
| `rooms_private_binding_v62` ×5 | 5 of 5 runs pass (1/1 each, 33 s) |
| `calls_two_node_v62` ×3 | 3 of 3 runs pass (2/2 each, 13–14 s) |
| `room_mail_loop_v62` | 2/2 pass |
| `deferral_v62` | 2/2 pass |
| `traces_local` | 29 pass, 1 FAIL (`a_replay_keeps_no_llm_call_rows`, P1) |
| `amendment_profile` | 8/8 pass |
| `localization_gate` | 8 pass, 1 FAIL (`localization_bundles_pass_the_guard`, C1); `server_emitted_message_id_coverage_does_not_regress` passes |
| `loop_cadence_gate` | 4/4 pass |
| `release_gates` | 34 pass, 5 FAIL (G1), 4 ignored (external facts, by design) |

Not run: the library unit tests (`src/vocabulary_surface.rs:144`, as rev 14), a
`SPLIT_HOME=fold` run, a carry-off run, repeated runs of the 3-node cases, a test of a
resignation concluded on another node.

E1 still reproduces on the tags with the carry ON: at step 4 B's `pending_of` reports
`Waiting { lacks: [...] }` for the joiner's rows before the carry lands (`WITNESS` lines in
the run). The carry stays.

### Failures, with owners and evidence

| # | what | evidence | owner |
|---|---|---|---|
| P1 | A replay of a kept trace re-inserts its `trace_llm_calls` rows. Persist documents `keep_trace_local` as idempotent ("a replay stores nothing"); `trace_events` dedups, `trace_llm_calls` does not. | `a_replay_keeps_no_llm_call_rows`: `first Kept { events: 2, llm_calls: 1 }; replay Kept { events: 0, llm_calls: 1 }`; sqlite `insert_trace_llm_calls_batch` is a plain `INSERT` with no conflict clause (`src/store/sqlite.rs:1311`) | PERSIST |
| P2 | `FeedItem.family` is the header family id (`membership:.stage`, `key_grant:.axis`), not the dimension its doc names; the hook reads the dimension from the held statement | `ask::reads::feed_item` sets `family: a.family` (`src/ask/reads.rs:695`); `FEED_CLASSES` spells the template ids | PERSIST (doc), no server change needed |
| P3 | `seat::deferral_seat_at` cannot be reached: its inputs are private in `ask::seats` | §5 | PERSIST |
| P4 | `ask::produce::deferral_response` writes no `refs.head`, so no amendment from persist's producers is ever authorised | `real_rows_on_a_node`; the held approval has `answers` and no head | PERSIST |
| E1/E2 | rev 14 §5/§7 unchanged (persist `may_receive` answers `Undecided` for a pending joiner's rows); the carry stays ON | WITNESS lines, `rooms_private_two_node_v62` run | PERSIST (audience) |
| C1 | 37 of 279 server-emitted ids have no `en.json` entry in the pinned client bundle (ciris-client 0.5.243); `--strict` fails. Not a regression: the no-regress test passes | `localization_bundles_pass_the_guard` output | CLIENT (the release with the English texts, rev 12 §8 / rev 14 §6) |
| G1 | `planes::gate_signed_row_integrity`, `gate_kex_hybrid_and_occurrence`, `gate_identity_is_derived_never_claimed`, `gate_erasure_noise_floor`, and `ladder::gate0_the_unproven_gaps_are_still_gaps` (`tests/noise_floor.rs` is gone) | `release_gates` output | SERVER (the proof-less rungs, rev 12 §6, unchanged) |

## 7. Wheels

Both built with maturin 1.13.3 through the build scheduler (`--release --strip --offline
--auditwheel skip -i python3`, `CARGO_TARGET_DIR=$HOME/.cache/cirisserver-06-target`), from
the rev 15 tree (code as at `b4cbc2ce`). The older ciris_server wheels in those two
directories were replaced; nothing else there was touched.

| | release | test-anchor |
|---|---|---|
| features | `[tool.maturin]`: `extension-module` | `-F extension-module,test-anchor` |
| path | `/tmp/claude-1000/ciris06-wheel/ciris_server-0.5.255-cp310-abi3-linux_x86_64.whl` | `/tmp/claude-1000/ciris06-wheel/test-anchor/ciris_server-0.5.255-1testanchor-cp310-abi3-linux_x86_64.whl` (build tag `1testanchor`, as rev 12; contents as maturin wrote them) |
| sha256 | `1419222cff691a7be5c5c6966b4738a606520343db2de2447f0f989f651f5b89` | `e28a06ae3f9bfc224821846951efe65cbf447c31f66cc942c419e5be279d3652` |
| size | 28,556,015 bytes | 29,117,298 bytes |
| build | 771 s, memory peak 7.14 GB | 769 s, memory peak 7.51 GB |
| `tests/python_module_smoke.py` (fresh venv, `pip install --no-deps`, `python -I`) | SMOKE OK; `_test_anchor` False, no `_test_claim`; `amendment_profile()` unanchored, a bad id `ValueError` | SMOKE OK with `CIRIS_SMOKE_EXPECT_TEST_ANCHOR=1`: request → owner approval → amendment → `deferrals_of` → `amendment_profile` (`identity_amendment_unauthorized`, P4) |
| `harness/traces_pairing/smoke_traces.py` | SMOKE OK | SMOKE OK |

The trace smoke covers `LensClient` capture → the local store (`path: "local"`, 3 events)
→ `list_traces` / `read_trace` (each component's `data` equal to the tee'd emitted trace,
the e-mail address unscrubbed), a replay keeping 0, a wrapper `engine=` without
`keep_trace_local` storing nothing, `engine=` persist's own Engine keeping locally,
`seal_trace_for_sharing` (the e-mail scrubbed to `[EMAIL]`, the digest kept), the `self`
scope refused `trace_local_scope_unsupported`, the 0.5 verifier, and `amendment_profile`.
Smoke outputs sit beside each wheel (`smoke_*.txt`).

The version string stays the crate's 0.5.255.

## 8. What is left

- Persist: P1 (llm_calls replay), P3 (`deferral_seat_at` public), P4 (`refs.head` on a
  response), E1/E2; then the carry and the `HeldSeats` narrowing come out.
- A share trigger for traces (none in 0.6).
- The client release with the English texts (C1), the proof-less rungs (G1).
- The final re-pin to edge 47.0.1 / persist 62.0.3 and the 0.6.0 tag.
