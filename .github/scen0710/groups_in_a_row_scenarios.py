"""Right after a chat was made, groups with the same person, one after the other: how long until each is complete?

The Client's case of 2026-12-25 (0.7.9 on an iPhone): once 75 s, twice not within 180 s. A node takes 20 envelopes a
minute from one link (Edge's mail budget), and a group being made sends more than that.
"""
from __future__ import annotations

import os
import re
import time

from ciris_harness.server.ext.media_scenarios import found_room
from ciris_harness.server.mesh import _strip_ansi
from ciris_harness.server.scenarios import Ctx


def stage_groups_in_a_row(ctx: Ctx) -> None:
    a, b = ctx.pair()
    n, bar = int(os.environ.get("CIRIS_HARNESS_TIMES", "6")), float(os.environ.get("CIRIS_HARNESS_GROUP_S", "30"))
    took = []
    for i in range(n):
        t = time.monotonic()
        found_room(ctx, f"g{i}", [a, b] if i % 2 == 0 else [b, a])
        took.append(round(time.monotonic() - t, 1))
    said = {}
    for x in (a, b):
        text = _strip_ansi(x.log_path.read_text(errors="replace"))
        said[x.name] = {"refused for the rate": len(re.findall(r'outcome="rate_limited"', text)),
                        "sent again": len(re.findall(r"handed to the mesh again", text))}
    ctx.step("groups:in_a_row", proves=f"each group is complete within {bar} s", took=took, mail=said)
    if max(took) > bar:
        ctx.step.fail("groups:in_a_row_NOT", f"a group took {max(took)} s", [a, b], r"rate_limited|outbox|propos|accept")


STAGES = {"groups_in_a_row": stage_groups_in_a_row}
SCENARIOS = {"groups_in_a_row": ("pair-via-canonical", ["boot", "claim", "contact_request", "codes_chat", "groups_in_a_row"])}
PLANS = {"groups_in_a_row": "groups with the same person right after the chat, one after the other: how long until each is complete"}
