"""Pairing, process B (the server side): the agent-built components (process A) into
server 0.6's LensClient (feat/0.6-traces), with a no-op store host object (the agent's
MockLocalOnlyEngine contract: receive_and_persist returns zero counts) and the local tee.
usage: python -I pairing_b_server.py <components.json> <home> <tee_dir> [stamp]"""
import json, os, sys
import ciris_server as cs

comp_path, home, tee = sys.argv[1:4]
stamp = sys.argv[4] if len(sys.argv) > 4 else None
d = json.load(open(comp_path))
print("ciris_server", cs.__version__, "persist", cs.persist_version, "| capabilities", json.dumps(cs.trace_capabilities()))
identity = os.path.join(home, "identity")
os.makedirs(identity, exist_ok=True)
seed = os.path.join(identity, "ml_dsa_65.seed")
if not os.path.exists(seed):
    open(seed, "wb").write(os.urandom(32))
eng = cs.Engine(f"sqlite:///{home}/ciris.db", "pairing-agent", identity_dir=identity,
                keystore_alias="pairing-agent", create_identity_if_missing=True)
print("agent key:", eng.register_self_federation_key("agent"))

class MockLocalOnlyEngine:  # the agent's wrapper contract (services.py): store nothing
    def __init__(self, inner):
        self._inner = inner
    def __getattr__(self, name):
        return getattr(self._inner, name)
    def receive_and_persist(self, batch_bytes, pre_verified=False):
        return {"envelopes_processed": 0, "trace_events_inserted": 0, "signatures_verified": 0}

kw = {"engine": MockLocalOnlyEngine(eng), "deployment_profile": d["deployment_profile"], "local_copy_dir": tee}
if stamp:
    kw["trace_schema_version"] = stamp  # the pairing-only override (persist 62.0.0 does not admit 3.2.0)
lens = cs.LensClient(d["consent_timestamp"], d["trace_level"], **kw)
outs = []
for c in d["components"]:
    try:
        outs.append(lens.capture_event(c))
    except RuntimeError as e:
        outs.append({"raised": str(e)})
print("outcomes:", outs)
print("tee files:", sorted(os.listdir(tee)) if os.path.isdir(tee) else None)
