"""Smoke the 0.6 trace surface from Python: python -I smoke_traces.py <home>."""
import datetime as dt
import hashlib
import json
import os
import sys

import ciris_server as cs

home = sys.argv[1]
os.makedirs(home, exist_ok=True)
print("ciris_server", cs.__version__, "persist", getattr(cs, "persist_version", "?"))
for name in ["LensClient", "list_traces", "read_trace", "trace_capabilities", "verify_trace_v3", "import_traces"]:
    assert hasattr(cs, name), name
caps = cs.trace_capabilities()
print("capabilities:", json.dumps(caps))

# An engine opened the way the agent opens it (persistence/db/core.py): the
# ML-DSA-65 seed minted first, then Engine(identity_dir, keystore_alias,
# create_identity_if_missing=True); its key registered as an AGENT key.
identity_dir = os.path.join(home, "identity")
os.makedirs(identity_dir, exist_ok=True)
with open(os.path.join(identity_dir, "ml_dsa_65.seed"), "wb") as f:
    f.write(os.urandom(32))
eng = cs.Engine(f"sqlite:///{home}/ciris.db", "smoke-agent", identity_dir=identity_dir,
                keystore_alias="smoke-agent", create_identity_if_missing=True)
reg = [m for m in dir(eng) if "register" in m and "self" in m]
print("register methods:", reg)
agent = eng.register_self_federation_key("agent")
print("agent:", agent)

lc = cs.LensClient("2026-01-01T00:00:00Z", "detailed")
print("stamp:", lc.trace_schema_version)


def now(ms=0):
    return (dt.datetime.now(dt.timezone.utc) + dt.timedelta(milliseconds=ms)).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def sha(o):
    return hashlib.sha256(json.dumps(o, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


action = {"action": "speak", "parameters": {"content": "hi", "channel_id": "api_1"}}
events = [
    ("THOUGHT_START", {"runtime_instance_id": "rt-1", "identity_profile_status": "verified"}),
    ("ASPDMA_RESULT", {"selected_action": "speak", "selected_action_sha256": sha(action)}),
    ("ACTION_RESULT", {"execution_success": True, "effect_refs": [{"kind": "message", "id": "msg-1"}],
                       "parameter_sources": {"content": "drafter"}, "derived_fields": []}),
]
assert cs.persist_version.count(".") == 2 and all(x.isdigit() for x in cs.persist_version.split(".")), cs.persist_version

# 1. The store on persist 62.0.0: the door refuses (no trace blob plane, P0).
store_refusal = None
for i, (t, d) in enumerate(events):
    try:
        out = lc.capture_event({"event_type": t, "thought_id": "th-py", "timestamp": now(i - 3),
                                "agent_id_hash": "a1b2", "data": d})
        print(t, out)
    except RuntimeError as e:
        store_refusal = str(e)
print("store on 62.0.0:", store_refusal)
if "3.2.0" not in caps["supported_trace_schema_versions"] and store_refusal is not None:
    assert "store_not_implemented" in store_refusal, store_refusal

# 2. engine= a host object whose receive_and_persist is a no-op (the agent's
#    MockLocalOnlyEngine shape): sealed under the agent key, tee'd, handed over.
class NoStore:
    def __init__(self):
        self.batches = []
    def receive_and_persist(self, body, pre_verified=False):
        self.batches.append(bytes(body))
        return {"envelopes_processed": 0, "trace_events_inserted": 0, "signatures_verified": 0}

host = NoStore()
tee = os.path.join(home, "tee")
lc2 = cs.LensClient("2026-01-01T00:00:00Z", "detailed", engine=host, local_copy_dir=tee)
outs = [lc2.capture_event({"event_type": t, "thought_id": "th-py2", "timestamp": now(i - 3),
                           "agent_id_hash": "a1b2", "data": d}) for i, (t, d) in enumerate(events)]
print("outcomes:", outs)
assert outs[-1]["outcome"] == "sealed_and_persisted", outs[-1]
assert lc.capture_event({"event_type": "NOPE", "thought_id": "x", "timestamp": now(), "agent_id_hash": "a"})["outcome"] == "rejected"
import base64
batch = json.loads(host.batches[0])
assert os.path.exists(os.path.join(tee, "lens-batch-00000000.json"))
assert json.load(open(os.path.join(tee, "lens-batch-00000000.json"))) == batch, "tee == what the host received"
blob = base64.b64decode(batch["events"][0]["trace_blob"])
trace = json.loads(blob)
ar = [c for c in trace["components"] if c["event_type"] == "ACTION_RESULT"][0]["data"]
assert ar["parameter_sources"] == {"content": "drafter"}, ar
assert ar["effect_refs"][0]["id"] == "msg-1"
print("sealed blob:", len(blob), "bytes; stamp", trace["trace_schema_version"], "; level", trace["trace_level"])
print("list_traces (nothing stored):", cs.list_traces(), "| read_trace:", cs.read_trace("th-py2"))

# 3. A 0.5-form (3.0.0) trace, signed with the engine's own bound hybrid, verifies.
t3 = {"trace_id": "th-legacy", "thought_id": "th-legacy", "task_id": None, "agent_id_hash": "ah",
      "started_at": "2026-06-08T00:00:00Z", "completed_at": "2026-06-08T00:00:02Z", "trace_level": "generic",
      "trace_schema_version": "3.0.0",
      "components": [{"component_type": "action", "event_type": "ACTION_RESULT", "timestamp": "2026-06-08T00:00:02Z",
                      "data": {"action": "SPEAK", "attempt_index": 0}, "agent_id_hash": "ah"}]}
canonical = json.dumps(t3, sort_keys=True, separators=(",", ":")).encode()  # ASCII + ints: JCS
ed_sig, pqc_sig = cs.sign(canonical)
keys = cs.public_keys(agent)
print("public_keys members:", sorted(keys))
ed_pub = next(v for k, v in keys.items() if "ed25519" in k.lower())
pq_pub = next(v for k, v in keys.items() if "ml_dsa" in k.lower() or "pqc" in k.lower())
as_bytes = lambda v: v if isinstance(v, (bytes, bytearray)) else base64.b64decode(v)
t3 |= {"signature": base64.b64encode(ed_sig).decode(), "signature_ml_dsa_65": base64.b64encode(pqc_sig).decode(),
       "pubkey_ml_dsa_65": base64.b64encode(as_bytes(pq_pub)).decode(), "signature_key_id": agent}
assert cs.verify_trace_v3(t3, as_bytes(ed_pub)) is True
assert cs.verify_trace_v3(t3) is True, "key from the held key record"
t3["components"][0]["data"]["action"] = "DEFER"
assert cs.verify_trace_v3(t3, as_bytes(ed_pub)) is False
print("verify_trace_v3: ok")

nc = cs.LensClient(None, "generic")
nc.capture_event({"event_type": "THOUGHT_START", "thought_id": "th-nc", "timestamp": now(), "agent_id_hash": "a"})
r = nc.capture_event({"event_type": "ACTION_RESULT", "thought_id": "th-nc", "timestamp": now(), "agent_id_hash": "a"})
assert r == {"outcome": "consent_blocked", "reason": "no_consent"}, r

try:
    cs.import_traces("/nonexistent")
    raise SystemExit("import_traces should raise")
except NotImplementedError as e:
    print("import_traces:", e)
try:
    cs.LensClient("2026-01-01T00:00:00Z", "generic", trace_schema_version="9.9.9")
    raise SystemExit("unsupported stamp should raise")
except ValueError as e:
    print("bad stamp:", e)
print("SMOKE OK")
