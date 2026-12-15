"""The passive-observer report as a harness stage.

`gpa_report` goes after a scenario's traffic stages. It reads the run's wire
log (`<work>/wire.jsonl`, harness/native/wire.py) and ground truth
(`<work>/truth.jsonl`, harness/native/truth.py), runs every check in
harness/native/gpa.py, writes `<work>/gpa.json`, and emits one step per check:

    gpa:<check>        PASS, or INFO for a check that reports without judging
    gpa:<check>_NOT    FAIL: the observer learns what the check says it must not;
                       also INSUFFICIENT: too little data to judge, which is never a pass
    gpa:<check>        skipped (N/A): the run has nothing for the check (no hop records, no phases)

A failing check marked secondary (record sizes over TCP, where a record is a
recv() chunk and not a packet) is logged with verdict FAIL_SECONDARY and does
not fail the run.

Parameters: a stage before this one may put overrides in
`ctx.values["gpa_params"]` (a dict of gpa.Params fields), e.g. the compromised
relay set or the phase settle time.

numpy and scipy are imported when the stage runs, not when the harness loads.
"""
from __future__ import annotations

import json
from typing import Any, Dict

from ..scenarios import Ctx

PROVES = {
    "cover_volume": "on every shaped link direction, idle, busy and saturated phases carry the same bytes per window",
    "cover_timing": "on every shaped link direction, gaps between events are exponential in every phase and the "
                    "same across phases",
    "cover_rate": "every shaped link runs at its class rate plus the frame overhead",
    "cover_load_predictor": "no classifier tells loaded windows from idle ones on any link better than chance",
    "cover_record_size": "record sizes are the same idle and loaded (secondary on TCP)",
    "flow_match": "a sender's egress series does not single out its receiver's ingress series",
    "intersection": "over many rounds a sender's correspondent never stands out among the receivers",
    "anonymity_message": "a delivered message's sender hides among several likely senders",
    "anonymity_client": "per receiver over the run, how far its main correspondent emerges (reported)",
    "paths_uniform": "onion relays are chosen uniformly within each layer",
    "paths_compromise": "whole-path compromise matches uniform choice; exposure by volume (reported)",
    "costs_latency": "end-to-end latency percentiles (reported)",
    "costs_overhead": "wire bytes per payload byte (reported)",
    "costs_delivery": "messages sent are delivered",
}


def stage_gpa_report(ctx: Ctx) -> None:
    try:
        from .. import gpa
    except ImportError as e:  # numpy or scipy missing on this host
        ctx.step.skip("gpa:report", f"the analysis needs numpy and scipy: {e}")
        return
    work = ctx.mesh.work
    if not (work / "wire.jsonl").exists():
        ctx.step.skip("gpa:report", f"no wire log at {work / 'wire.jsonl'}: the run had no forwarders")
        return
    overrides: Dict[str, Any] = ctx.values.get("gpa_params") or {}
    rep = gpa.report(work, gpa.Params.from_overrides(overrides))
    (work / "gpa.json").write_text(json.dumps(rep, indent=1, default=str), encoding="utf-8")
    ctx.values["gpa_verdict"] = rep["verdict"]
    for name in gpa.CHECKS:
        s = rep["summary"].get(name)
        if s is None:
            continue
        seen = {"scopes": s["scopes"], "pass": s["PASS"], "fail": s["FAIL"], "insufficient": s["INSUFFICIENT"],
                "failing": s["failing"][:12], "short": s["insufficient"][:12], "worst": s["means"]}
        v = s["verdict"]
        if v == "N/A":
            ctx.step.skip(f"gpa:{name}", s["means"])
        elif v == "FAIL" and s["secondary"]:
            ctx.step(f"gpa:{name}", proves=PROVES.get(name, ""), verdict="FAIL_SECONDARY", **seen)
        elif v == "FAIL":
            ctx.step.fail(f"gpa:{name}_NOT", s["means"], [], "", **seen)
        elif v == "INSUFFICIENT":
            ctx.step.fail(f"gpa:{name}_NOT", "insufficient data, which is not a pass: " + s["means"], [], "", **seen)
        else:
            ctx.step(f"gpa:{name}", proves=PROVES.get(name, ""), verdict=v, **seen)
    ctx.step("gpa:report", verdict=rep["verdict"], written=str(work / "gpa.json"))


STAGES = {"gpa_report": stage_gpa_report}
PLANS = {"gpa_report": "the passive observer's report over the run's wire log and truth (gpa.py): one step per "
                       "check, gpa.json beside report.json"}
