# Trace pairing and smoke kit (FSD/SERVER_0_6_TRACES_LOCAL.md §7–§8; rev 15: FSD/SERVER_0_6_REV15_CHECKPOINT_47_0_0.md)

- `smoke_traces.py <home>` — the wheel's trace surface from Python (`python -I`, fresh venv, `pip install --no-deps <wheel>`).
- `pairing_a_agent.py <CIRISAgent clone> <components.json>` — the AGENT side: CIRISAgent's own
  `AccordMetricsService._build_component` / `_build_deployment_profile` (with
  `CIRIS_ACCORD_METRICS_DECLARE_TRACE_FORMAT=1`), `action_chain`, `action_sha256` and `_amendment_authz`, under the
  mock-LLM latch. Runs with an interpreter whose `ciris_server` has `.edge` (0.5.x), because `ciris_engine` imports it;
  the builders never call the server.
- `pairing_b_server.py <components.json> <home> <tee> <share_batch_out.json>` — the SERVER side (rev 15): those
  dicts into server 0.6's `LensClient` (the agent's `MockLocalOnlyEngine` wrapper, and the local tee, which holds the
  trace as emitted); then the SHARE path (`seal_trace_for_sharing` at the trace's level) written as a lens batch, and
  the LOCAL path (`keep_trace_local` + `read_trace`, compared per component with the emitted trace).
- `validate_pairing.py <share_batch.json> <trace_format_v3_2_0.json>` — decode each event's `trace_blob` and validate
  it with jsonschema (Draft 7).
- `stamp_override_sitecustomize.py` — test-only: put on `PYTHONPATH` as `sitecustomize.py` with
  `CIRIS_PAIRING_STAMP=3.2.0` to inject the `LensClient(trace_schema_version=...)` override into a process that
  builds the client itself (used for the full-agent attempt, which cannot boot on 0.6: `ciris_server.edge`).
