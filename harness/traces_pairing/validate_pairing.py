"""Validate a sealed batch (a share-path lens batch) against trace_format_v3_2_0.json.
python -I validate_pairing.py <batch.json> <schema.json>"""
import base64, hashlib, json, sys
import jsonschema

batch = json.load(open(sys.argv[1]))
schema = json.load(open(sys.argv[2]))
print("schema sha256", hashlib.sha256(open(sys.argv[2], "rb").read()).hexdigest())
v = jsonschema.Draft7Validator(schema)
ok = True
for i, ev in enumerate(batch["events"]):
    blob = base64.b64decode(ev["trace_blob"])
    trace = json.loads(blob)
    print(f"event {i}: trace_id={trace['trace_id']} level={trace.get('trace_level')} stamp={trace.get('trace_schema_version')} "
          f"components={len(trace['components'])} blob_sha256={hashlib.sha256(blob).hexdigest()}")
    print("  deployment_profile:", json.dumps(trace.get("deployment_profile"), sort_keys=True))
    kinds = sorted({c["data"].get("run_kind") for c in trace["components"]} - {None})
    print("  run_kind in data:", kinds, "| top-level run_kind:", trace.get("run_kind"))
    new = []
    for c in trace["components"]:
        for k in ("effect_refs", "selected_action_sha256", "final_action_sha256", "judged_action_sha256",
                  "executed_action_sha256", "runtime_instance_id", "identity_profile_sha256",
                  "identity_profile_status", "parameter_sources", "derived_fields", "boot_index"):
            if k in c["data"]:
                new.append(f"{c['event_type']}.{k}")
        cm = c["data"].get("context_manifest") or {}
        for s in cm.get("segments") or []:
            for k in ("approved_sha256", "text_sha256", "text_span"):
                if k in (s.get("authz") or {}):
                    new.append(f"LLM_CALL.context_manifest.segments[].authz.{k}")
    print("  E-members present:", sorted(set(new)))
    errs = sorted(v.iter_errors(trace), key=lambda e: list(e.absolute_path))
    if errs:
        ok = False
        print(f"  INVALID: {len(errs)} violation(s); first: path=/{'/'.join(map(str, errs[0].absolute_path))} "
              f"schema_path={'/'.join(map(str, errs[0].absolute_schema_path))}: {errs[0].message[:300]}")
        for e in errs[1:6]:
            print(f"   - /{'/'.join(map(str, e.absolute_path))}: {e.message[:200]}")
    else:
        print("  VALID against trace_format_v3_2_0.json")
print("ALL VALID" if ok else "NOT VALID")
