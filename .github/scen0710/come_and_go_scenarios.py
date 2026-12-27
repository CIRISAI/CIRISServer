"""Four people with voice and picture, and somebody comes or goes every half minute: does everybody who is in hear everybody?

Three are in the call and the fourth joins; the second leaves and comes back; the one who opened the call leaves and comes
back. After each of it: how long nobody who stayed was heard, how soon the one who came is heard and hears, and whether in the
last seconds every direction carries the voice.
"""
from __future__ import annotations

import os
import time
from typing import Dict, List

from ciris_harness.server import mediastream as ms
from ciris_harness.server.ext.media_scenarios import Call, among, found_room, pairs_of, ring_and_answer
from ciris_harness.server.scenarios import Ctx

ROUNDS, PHASE_S = int(os.environ.get("COME_ROUNDS", "3")), float(os.environ.get("COME_PHASE_S", "30"))


def stage_come_and_go(ctx: Ctx) -> None:
    by = {n.name: n for n in ctx.mesh.people}
    a, b, c, d = by["alice"], by["bob"], by["carol"], by["dave"]
    room = found_room(ctx, "come_and_go", [a, b, c, d])
    bad: List[str] = []
    for k in range(ROUNDS):
        call = Call(ctx, room)
        ring_and_answer(ctx, call, [a, b, c], True, f"come_and_go:{k}")
        inside: Dict[str, str] = {}

        def come(n, name, press=True) -> None:
            if press and call.join(n, True).get("call_id") != call.call_id:
                bad.append(f"{k}:{name} opened another call")
            call.stream(n, ms.Shape(), name=name)
            inside[n.name] = name

        def go(n) -> None:
            call.stop(inside.pop(n.name))
            n.api("DELETE", f"/v1/chat/{room}/call?left=left")

        for n in (a, b, c):
            come(n, n.name, press=False)
        call.wait_hearing(pairs_of(list(inside.values())), 60)
        time.sleep(10)
        for what, act in (("dave_comes", lambda: come(d, "dave")), ("bob_goes", lambda: go(b)), ("bob_comes_back", lambda: come(b, "bob~2")),
                          ("the_opener_goes", lambda: go(a)), ("the_opener_comes_back", lambda: come(a, "alice~2"))):
            stayed = [v for v in inside.values()]
            t0 = call.trace.mark(f"{k}:{what}")
            act()
            time.sleep(PHASE_S)
            t1 = call.trace.mark(f"{k}:{what}:end")
            now = list(inside.values())
            stay = [x for x in stayed if x in now]
            # Who stayed: the longest silence of a voice from the event on.
            per = call.trace.window(t0, t1, among(stay), call.starts())
            gaps = {s: v.get("longest_gap_ms") for s, v in per.items() if s.endswith(":audio") and v.get("sent")}
            last = call.trace.window(t1 - int(6e9), t1 - int(1e9), among(now), call.starts())
            voice = {s: v.get("delivery_pct") for s, v in last.items() if s.endswith(":audio")}
            want = len(now) * (len(now) - 1)
            silent = sorted(s for s, v in voice.items() if (v or 0) < 50) + ["?"] * (want - len(voice))
            pict = [v.get("delivery_pct") or 0 for s, v in last.items() if s.endswith(":video")]
            ctx.step(f"come_and_go:{k}:{what}", proves="half a minute later everybody who is in hears everybody", people=len(now), silent=silent,
                     longest_silence_of_those_who_stayed_ms=max([g for g in gaps.values() if g is not None], default=None),
                     worst_voice_pct=min(voice.values(), default=None), pictures_pct=round(sum(pict) / len(pict), 1) if pict else None)
            if silent:
                bad.append(f"{k}:{what}")
        call.close()
        time.sleep(8)
    if bad:
        ctx.step.fail("come_and_go_NOT", f"somebody isn't heard after: {bad}", list(by.values()), r"call|leg|mls|epoch|alm")


STAGES = {"come_and_go": stage_come_and_go}
SCENARIOS = {"come_and_go": ("quad-codes-only", ["boot", "claim", "codes", "come_and_go"])}
PLANS = {"come_and_go": "a call of four with pictures where people come and go: everybody who is in hears everybody"}
