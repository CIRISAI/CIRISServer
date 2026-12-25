"""One person, two devices, a chat of two: the call is opened on one device, and a few seconds later, before anybody has
answered, the same person presses call on the other one.

Seen by the Client on 0.7.9 (2026-12-25): the friend's node said "I am not in it", the second device took that for "nobody
is in it", opened a call of its own and rang the friend again; the first device stayed alone in the first call.
"""
from __future__ import annotations

import time
from typing import Any, Dict

from ciris_harness.server.ext import call_devices_scenarios as cd
from ciris_harness.server.ext.call_devices_scenarios import LOG, _BEFORE, _nodes, cs
from ciris_harness.server.scenarios import Ctx

DELAYS = (3.0, 1.0, 6.0, 0.0)


def stage_own_device_presses(ctx: Ctx) -> None:
    computer, phone, other, room = _nodes(ctx)
    cs.VIDEO["on"] = False
    for i, delay in enumerate(DELAYS):
        tag = f"own_device_presses:{i}"
        t0, rang = time.monotonic(), set()

        def look() -> None:
            st, r = other.api("GET", "/v1/calls/ringing")
            text = str(r) if st == 200 else ""
            for j in (first, second):
                c = str((j or {}).get("call_id"))
                if c in text:
                    rang.add(c)

        second: Dict[str, Any] = {}
        st1, first = cs._join(ctx, computer, room)
        while time.monotonic() - t0 < delay:
            look()
            time.sleep(0.2)
        t1 = time.monotonic()
        st2, second = cs._join(ctx, phone, room)
        took = round(time.monotonic() - t1, 1)
        for _ in range(20):
            look()
            time.sleep(0.2)
        st3, third = cs._join(ctx, other, room)
        same = cs._same_call(ctx, tag, [computer, phone, other], room, 30)
        ids = [cs._short(x.get("call_id")) for x in (first, second, third)]
        ctx.step(f"{tag}:said", proves="the second device is in the call of the first, and the friend was rung for one",
                 pressed_after_s=delay, press_took_s=took, status=[st1, st2, st3], calls=ids, rang_for=len(rang), same=bool(same))
        if not same or len(rang) > 1 or (delay >= 3 and ids[1] != ids[0]):
            ctx.step.fail(f"{tag}:said_NOT", "one person ended up in two calls, or the friend was rung for two",
                          [computer, phone, other], LOG, calls=ids, rang_for=len(rang))
        if same:
            cs._talk(ctx, tag, [computer, phone, other], room, hold=4)
        cs._all_leave(ctx, [computer, phone, other], room)
        time.sleep(6)


STAGES = {"own_device_presses": stage_own_device_presses}
SCENARIOS = {"own_device_presses": ("pair-plus-device", [*_BEFORE, "own_device_presses"])}
PLANS = {"own_device_presses": "a person presses call on their second device while the first one is still ringing the friend"}
