"""How long after the answer are two people in the call, by how long it rang before?

The Client on a real iPhone and a Mac (2026-12-26, 0.7.9): answered after 1.5 s of ringing, let in after 0.9 to 3 s; after
5 s of ringing, after 5.7 and 6.1 s.
"""
from __future__ import annotations

import json
import os
import subprocess
import threading
import time
from typing import Any, Dict

from ciris_harness.server.ext import call_contract_scenarios as cc
from ciris_harness.server.ext import call_split_scenarios as cs
from ciris_harness.server.scenarios import Ctx

RINGS = [float(x) for x in os.environ.get("RINGS", "0.5,1.5,3,5,7,10,15,25").split(",")]
TIMES = int(os.environ.get("RING_TIMES", "3"))
#: The first call after which both nodes are started again (0: never).
PROFILE_AT = {int(x) for x in os.environ.get("RING_PROFILE_AT", "0").split(",")}
RESTART_AT = int(os.environ.get("RING_RESTART_AT", "0"))


def _in(n: Any, room: str) -> bool:
    j = cs._joined(n, room)
    text = json.dumps(j)
    return bool(j) and "waiting_to_be_let_in" not in text and '"connected": true' in text


def _measure(ctx: Ctx, a: Any, b: Any, room: str) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    nth, row = 0, []
    for k in range(TIMES):
        for ring in RINGS:
            nth += 1
            if nth == RESTART_AT:
                for n in (a, b):
                    n.stop()
                    n.start()
                time.sleep(20)
            cpu0 = [sum(int(v) for v in open(f"/proc/{n.proc.pid}/stat").read().rsplit(")", 1)[1].split()[11:13]) for n in (a, b)]
            t0 = time.monotonic()
            st, _ = cs._join(ctx, a, room)
            opened = round(time.monotonic() - t0, 2)
            while "call_id" not in json.dumps(b.api("GET", "/v1/calls/ringing")[1]) and time.monotonic() - t0 < 30:
                time.sleep(0.05)
            heard = round(time.monotonic() - t0, 2)
            time.sleep(ring)
            t1, when = time.monotonic(), {}

            def watch(n: Any) -> None:
                while time.monotonic() - t1 < 40:
                    if _in(n, room):
                        when[n.name] = round(time.monotonic() - t1, 2)
                        return
                    time.sleep(0.05)

            ws = [threading.Thread(target=watch, args=(n,)) for n in (a, b)]
            [w.start() for w in ws]
            probes = []
            if nth in PROFILE_AT:
                for n in (a, b):
                    out_ = f"{os.environ.get('RUNNER_TEMP', '/tmp')}/perf-{nth}-{n.name}.data"
                    probes.append(subprocess.Popen(["sudo", "perf", "record", "-q", "-F", "199", "-g", "--call-graph", "dwarf,24576", "-o", out_, "-p",
                                                    str(n.proc.pid), "--", "sleep", "6"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
                time.sleep(0.5)
            st2, _ = cs._join(ctx, b, room, None)
            answered = round(time.monotonic() - t1, 2)
            [w.join() for w in ws]
            ctx.step(f"ringing:{ring:g}:{k}", rang_s=ring, status=[st, st2], opened_s=opened, heard_s=heard, press_took_s=answered,
                     both_in_s=max(when.values()) if len(when) == 2 else None, each=when)
            cpu1 = [sum(int(v) for v in open(f"/proc/{n.proc.pid}/stat").read().rsplit(")", 1)[1].split()[11:13]) for n in (a, b)]
            row.append([nth, ring, max(when.values()) if len(when) == 2 else None, [round((y - x) / os.sysconf("SC_CLK_TCK"), 1) for x, y in zip(cpu0, cpu1)]])
            out.setdefault(str(ring), []).append(max(when.values()) if len(when) == 2 else None)
            [x.wait() for x in probes]
            cs._hang_up(ctx, b, room)
            cs._hang_up(ctx, a, room)
            time.sleep(4)
    ctx.step("ringing:row", proves="every call in turn: which one, how long it rang, seconds until both are in, CPU seconds of caller and callee "
             "from the press to then", calls=row)
    ctx.step("ringing:table", proves="seconds from the answer until both are in the call, by how long it rang", both_in_s=out)
    return {"both_in_s": out}


STAGES = {"ringing_time": cc._stage("ringing_time", _measure, "how long it rang doesn't matter for how soon both are in the call")}
SCENARIOS = {"ringing_time": ("pair-codes-only", ["boot", "claim", "codes", "codes_chat", "ringing_time"]),
             "ringing_time_relay": ("pair-via-canonical", ["boot", "claim", "contact_request", "codes_chat", "ringing_time"])}
PLANS = {"ringing_time": "calls answered after a short and after a long time of ringing: how soon both are in"}
