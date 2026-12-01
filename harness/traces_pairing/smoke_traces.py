"""Smoke the 0.6 trace surface from Python (rev 15, persist 62.0.2): python -I smoke_traces.py <home>.

LensClient capture -> local store (keep_trace_local: unscrubbed, no signed row) -> list_traces / read_trace;
a wrapper engine without keep_trace_local stores nothing; the share seal; the scope refusal; the 0.5 verifier."""
import base64
import datetime as dt
import hashlib
import json
import os
import sys

import ciris_server as cs

home = sys.argv[1]
os.makedirs(home, exist_ok=True)
print("ciris_server", cs.__version__, "persist", getattr(cs, "persist_version", "?"))
for name in ["LensClient", "list_traces", "read_trace", "trace_capabilities", "verify_trace_v3", "import_traces",
             "keep_trace_local", "seal_trace_for_sharing", "amendment_profile"]:
    assert hasattr(cs, name), name
caps = cs.trace_capabilities()
print("capabilities:", json.dumps(caps))
assert caps["trace_schema_version"] == "3.2.0", caps
assert "3.2.0" in caps["vendored_trace_formats"], caps

identity_dir = os.path.join(home, "identity")
os.makedirs(identity_dir, exist_ok=True)
with open(os.path.join(identity_dir, "ml_dsa_65.seed"), "wb") as f:
    f.write(os.urandom(32))
eng = cs.Engine(f"sqlite:///{home}/ciris.db", "smoke-agent", identity_dir=identity_dir,
                keystore_alias="smoke-agent", create_identity_if_missing=True)
agent = eng.register_self_federation_key("agent")
print("agent:", agent)


def now(ms=0):
    return (dt.datetime.now(dt.timezone.utc) + dt.timedelta(milliseconds=ms)).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def sha(o):
    return hashlib.sha256(json.dumps(o, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


text = "Ask Alice Smith at alice.smith@example.com"
action = {"action": "speak", "parameters": {"content": "hi", "channel_id": "api_1"}}
events = [
    ("THOUGHT_START", {"runtime_instance_id": "rt-1", "identity_profile_status": "verified"}),
    ("ASPDMA_RESULT", {"selected_action": "speak", "selected_action_sha256": sha(action)}),
    ("ACTION_RESULT", {"execution_success": True, "content": text, "effect_refs": [{"kind": "message", "id": "msg-1"}],
                       "parameter_sources": {"content": "drafter"}}),
]

# 1. LensClient capture -> the local store (no engine=: the open Engine's local door) -> read back.
tee = os.path.join(home, "tee")
lc = cs.LensClient("2026-01-01T00:00:00Z", "detailed", local_copy_dir=tee)
print("stamp:", lc.trace_schema_version)
outs = [lc.capture_event({"event_type": t, "thought_id": "th-py", "timestamp": now(i - 3), "agent_id_hash": "a1b2", "data": d})
        for i, (t, d) in enumerate(events)]
print("outcomes:", outs)
assert outs[-1]["outcome"] == "sealed_and_persisted" and outs[-1]["path"] == "local", outs[-1]
assert outs[-1]["trace_events_inserted"] == 3 and outs[-1]["signatures_verified"] == 0, outs[-1]
emitted = json.load(open(os.path.join(tee, "lens-batch-00000000.json")))  # the tee: the trace as emitted
listed = cs.list_traces()
print("list_traces:", listed)
assert [t["trace_id"] for t in listed] == ["th-py"], listed
back = cs.read_trace("th-py")
print("read_trace components:", [c["event_type"] for c in back["components"]])
assert back["trace_schema_version"] == "3.2.0", back
for b, e in zip(back["components"], emitted["components"]):
    assert canon(b["data"]) == canon(e["data"]), (b, e)
assert [c for c in back["components"] if c["event_type"] == "ACTION_RESULT"][0]["data"]["content"] == text, "kept unscrubbed"
assert cs.read_trace("nope") is None
r = cs.keep_trace_local(emitted)
assert r == {"events": 0, "llm_calls": 0}, ("a replay keeps nothing", r)

# 2. A wrapper engine= without keep_trace_local (the agent's MockLocalOnlyEngine shape) stores nothing.
class NoStore:
    def receive_and_persist(self, body, pre_verified=False):
        raise AssertionError("the local path never calls the batch door")

lc2 = cs.LensClient("2026-01-01T00:00:00Z", "detailed", engine=NoStore())
outs2 = [lc2.capture_event({"event_type": t, "thought_id": "th-py2", "timestamp": now(i - 3), "agent_id_hash": "a1b2", "data": d})
         for i, (t, d) in enumerate(events)]
assert outs2[-1]["path"] == "host_declined" and outs2[-1]["trace_events_inserted"] == 0, outs2[-1]
assert cs.read_trace("th-py2") is None
# engine= the open persist Engine itself: kept locally.
lc3 = cs.LensClient("2026-01-01T00:00:00Z", "generic", engine=eng)
outs3 = [lc3.capture_event({"event_type": t, "thought_id": "th-py3", "timestamp": now(i - 3), "agent_id_hash": "a1b2", "data": d})
         for i, (t, d) in enumerate(events)]
assert outs3[-1]["path"] == "local" and outs3[-1]["trace_events_inserted"] == 3, outs3[-1]
assert lc.capture_event({"event_type": "NOPE", "thought_id": "x", "timestamp": now(), "agent_id_hash": "a"})["outcome"] == "rejected"

# 3. The share seal (no automatic caller): scrubbed at the level, signed; digests survive.
sealed = cs.seal_trace_for_sharing(emitted)
shared = json.loads(sealed["trace_blob"])
sar = [c for c in shared["components"] if c["event_type"] == "ACTION_RESULT"][0]["data"]
print("shared content:", sar["content"], "| statement", len(sealed["statement"]), "bytes")
assert "alice.smith@example.com" not in sar["content"], sar
assert [c for c in shared["components"] if c["event_type"] == "ASPDMA_RESULT"][0]["data"]["selected_action_sha256"] == sha(action)
assert cs.read_trace("th-py")["components"][2]["data"]["content"] == text, "the local copy is unchanged"

# 4. A non-federation scope is refused by the local door.
try:
    cs.keep_trace_local(dict(emitted, trace_id="th-self", cohort_scope="self"))
    raise SystemExit("a self-scope trace should be refused")
except ValueError as e:
    assert "trace_local_scope_unsupported" in str(e), e
    print("self scope:", str(e)[:80])

# 5. A 0.5-form (3.0.0) trace, signed with the engine's own bound hybrid, verifies.
t3 = {"trace_id": "th-legacy", "thought_id": "th-legacy", "task_id": None, "agent_id_hash": "ah",
      "started_at": "2026-06-08T00:00:00Z", "completed_at": "2026-06-08T00:00:02Z", "trace_level": "generic",
      "trace_schema_version": "3.0.0",
      "components": [{"component_type": "action", "event_type": "ACTION_RESULT", "timestamp": "2026-06-08T00:00:02Z",
                      "data": {"action": "SPEAK", "attempt_index": 0}, "agent_id_hash": "ah"}]}
canonical = json.dumps(t3, sort_keys=True, separators=(",", ":")).encode()  # ASCII + ints: JCS
ed_sig, pqc_sig = cs.sign(canonical)
keys = cs.public_keys(agent)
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

# 6. amendment_profile: nothing held -> unanchored.
prof = cs.amendment_profile()
print("amendment_profile:", prof)
assert prof["state"] == "unanchored" and prof["rows"] == {}, prof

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
