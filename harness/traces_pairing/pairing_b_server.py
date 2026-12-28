"""Pairing, process B (the server side, rev 15 / persist 62.0.2): the agent-built components (process A) into
server 0.6's LensClient with the agent's MockLocalOnlyEngine wrapper and the local tee (the tee holds the trace as
emitted; the mock trace is refused after it), then:
  - the SHARE path: seal_trace_for_sharing(trace) at the trace's level (detailed), written as a lens batch for
    validate_pairing.py;
  - the LOCAL path: keep_trace_local(trace) on a scratch store and read_trace back, compared with the emitted trace.
usage: python -I pairing_b_server.py <components.json> <home> <tee_dir> <share_batch_out.json>"""
import base64, json, os, sys
import ciris_server as cs

comp_path, home, tee, out_path = sys.argv[1:5]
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

lens = cs.LensClient(d["consent_timestamp"], d["trace_level"], engine=MockLocalOnlyEngine(eng),
                     deployment_profile=d["deployment_profile"], local_copy_dir=tee)
outs = []
for c in d["components"]:
    try:
        outs.append(lens.capture_event(c))
    except RuntimeError as e:
        outs.append({"raised": str(e)})
print("outcomes:", outs)
files = sorted(os.listdir(tee))
print("tee files:", files)
emitted = json.load(open(os.path.join(tee, files[-1])))
print("emitted: trace_id", emitted["trace_id"], "level", emitted["trace_level"], "stamp", emitted["trace_schema_version"],
      "components", len(emitted["components"]))

# SHARE path at the trace's level.
sealed = cs.seal_trace_for_sharing(emitted)
batch = {"events": [{"event_type": "complete_trace", "trace_level": emitted["trace_level"],
                     "statement": base64.b64encode(sealed["statement"]).decode(),
                     "trace_blob": base64.b64encode(sealed["trace_blob"]).decode()}],
         "trace_level": emitted["trace_level"], "trace_schema_version": emitted["trace_schema_version"]}
json.dump(batch, open(out_path, "w"))
print("share-path batch written:", out_path)

# LOCAL path: keep the emitted trace, read it back.
kept = cs.keep_trace_local(emitted)
back = cs.read_trace(emitted["trace_id"])
canon = lambda o: json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
same = [canon(b["data"]) == canon(e["data"]) and b["event_type"] == e["event_type"]
        for b, e in zip(back["components"], emitted["components"])]
print("local: kept", kept, "| read back", len(back["components"]), "components | data byte-identical per component:", same)
print("LOCAL BYTE-IDENTICAL" if all(same) and len(same) == len(emitted["components"]) else "LOCAL DIFFERS")
