# Trace pairing and smoke kit (FSD/SERVER_0_6_TRACES_LOCAL.md §7–§8)

- `smoke_traces.py <home>` — the wheel's trace surface from Python (`python -I`, fresh venv, `pip install --no-deps <wheel>`).
- `pairing_a_agent.py <CIRISAgent clone> <components.json>` — the AGENT side: CIRISAgent's own
  `AccordMetricsService._build_component` / `_build_deployment_profile` (with
  `CIRIS_ACCORD_METRICS_DECLARE_TRACE_FORMAT=1`), `action_chain`, `action_sha256` and `_amendment_authz`, under the
  mock-LLM latch. Runs with an interpreter whose `ciris_server` has `.edge` (0.5.x), because `ciris_engine` imports it;
  the builders never call the server.
- `pairing_b_server.py <components.json> <home> <tee> [stamp]` — the SERVER side: those dicts into server 0.6's
  `LensClient` (a no-op store host object with the agent's `MockLocalOnlyEngine` contract, and the local tee).
- `validate_pairing.py <lens-batch.json> <trace_format_v3_2_0.json>` — decode each event's `trace_blob` and validate
  it with jsonschema (Draft 7).
- `stamp_override_sitecustomize.py` — test-only: put on `PYTHONPATH` as `sitecustomize.py` with
  `CIRIS_PAIRING_STAMP=3.2.0` to inject the `LensClient(trace_schema_version=...)` override into a process that
  builds the client itself (used for the full-agent attempt, which cannot boot on 0.6: `ciris_server.edge`).
