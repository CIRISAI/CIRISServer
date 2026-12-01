"""Pairing, process A (the agent side): CIRISAgent trace/action-chain-320 builders -> server 0.6 LensClient (feat/0.6-traces).

The full agent cannot boot on the 0.6 module (it imports ciris_server.edge), so this drives the
agent's OWN AccordMetricsService component builders and deployment_profile builder in process,
under the mock-LLM latch, into the 0.6 LensClient with the agent's MockLocalOnlyEngine (no-op store)
and the local tee. usage: python pairing_driver.py <agent_clone> <home> <tee_dir>
"""
import hashlib, json, os, sys
from datetime import datetime, timedelta, timezone

clone, out_path = sys.argv[1:3]
sys.path.insert(0, clone)
os.environ.update({
    "CIRIS_ACCORD_METRICS_CONSENT": "true",
    "CIRIS_ACCORD_METRICS_CONSENT_TIMESTAMP": "2025-01-01T00:00:00Z",
    "CIRIS_ACCORD_METRICS_TRACE_LEVEL": "detailed",
    "CIRIS_ACCORD_METRICS_DECLARE_TRACE_FORMAT": "1",
})

from ciris_engine.logic.utils.mock_llm_guard import mark_mock_llm_active
from ciris_adapters.ciris_accord_metrics.services import AccordMetricsService, TraceDetailLevel
from ciris_engine.logic.infrastructure.handlers import action_chain
from ciris_engine.logic.prompt_assembly.segmenting import _amendment_authz
from ciris_engine.logic.utils.action_digest import action_sha256

mark_mock_llm_active("pairing-driver")  # the QA mock run's latch: run_kind "mock"

svc = AccordMetricsService(config={"adapter_id": "pairing"}, agent_id="pairing-agent")
assert svc._trace_level == TraceDetailLevel.DETAILED, svc._trace_level
profile = svc._build_deployment_profile()
print("deployment_profile:", json.dumps(profile, sort_keys=True))

tid, task = "th_pairing_320", "task_pairing_320"
agent_hash = hashlib.sha256(b"pairing-agent").hexdigest()[:16]
t0 = datetime.now(timezone.utc) - timedelta(seconds=10)
ts = lambda i: (t0 + timedelta(milliseconds=200 * i)).isoformat()

selected = {"name": "create_ticket", "parameters": {}, "channel_id": None}
final = {"name": "create_ticket", "parameters": {"goal_description": "Fix the latch", "notes": "n"}, "channel_id": None}
action_chain.record_stage_parameters(tid, action_chain.Stage.DRAFTER, selected)
action_chain.record_stage_parameters(tid, action_chain.Stage.SECOND_PASS, final)
action_chain.record_effect(tid, action_chain.EffectRef(kind=action_chain.EffectKind.TICKET, id="PROP-7F3A21",
                                                       handed_sha256=action_sha256("tool", final)))
executed = {**final, "channel_id": "api_pairing"}
effects, sources = action_chain.take(tid, executed)

text = "Ally keeps personal contact details out of tickets."
rendering = f"- {text}"
authz = _amendment_authz({"node_id": "agent/identity/amendment/x", "content": text,
                          "approved_sha256": hashlib.sha256(text.encode()).hexdigest(), "verified": True,
                          "wa_id": "wa-1"}, 0, rendering)
authz_d = authz.model_dump(mode="json", exclude_none=True) if hasattr(authz, "model_dump") else dict(authz)

events = [
    ("THOUGHT_START", {"thought_type": "standard", "round_number": 1, "thought_depth": 0,
                       "runtime_instance_id": "b" * 32, "identity_profile_sha256": hashlib.sha256(b"profile").hexdigest(),
                       "identity_profile_status": "verified"}),
    ("ASPDMA_RESULT", {"selected_action": "tool", "selection_confidence": 0.9,
                       "selected_action_sha256": action_sha256("tool", selected)}),
    ("VERB_SECOND_PASS_RESULT", {"verb": "tool", "original_action": "tool", "final_action": "tool",
                                 "final_action_sha256": action_sha256("tool", final)}),
    ("LLM_CALL", {"handler_name": "ConscienceEntropy", "service_name": "llm", "model": "mock-model", "duration_ms": 3.0,
                  "status": "ok", "parent_event_type": "CONSCIENCE_RESULT", "parent_attempt_index": 0,
                  "context_manifest": {"stage": "conscience", "segments": [
                      {"segment_id": "identity:amendment:0", "kind": "amendment", "authz": authz_d}]}}),
    ("CONSCIENCE_RESULT", {"conscience_passed": True, "action_was_overridden": False,
                           "judged_action_sha256": action_sha256("tool", final),
                           "final_action_sha256": action_sha256("tool", final)}),
    ("ACTION_RESULT", {"execution_success": True, "action_executed": "tool",
                       "executed_action_sha256": action_sha256("tool", executed),
                       "effect_refs": effects, "parameter_sources": sources,
                       "derived_fields": [{"field": "metadata.__proposal__.goal_description", "from": "goal_description"}]}),
]
comps = []
for i, (et, ev) in enumerate(events):
    ev = {**ev, "timestamp": ts(i), "task_id": task}
    comps.append(svc._build_component(et, tid, ev, agent_hash))
json.dump({"consent_timestamp": svc._consent_timestamp, "trace_level": svc._trace_level.value,
           "deployment_profile": profile, "components": comps}, open(out_path, "w"), indent=1)
print("wrote", out_path, len(comps), "components")
