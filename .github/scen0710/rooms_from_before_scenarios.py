"""Rooms made by the version before, opened by the new one: is everybody still a member, and does everything go on?

For the Kernel's rule that a founding which leaves a declared duty unheld seats nobody (Edge's question, 2026-12-25),
and for the way back with rooms, messages and files in the home. The run starts on the OLDER program (`--binary`);
`CIRIS_HARNESS_NEWER_BIN` is the new one.

A chat of two and a group of two, text both ways, a small file in a message and a photo-sized one. Then: both on the
new one; Bob back on the older; both on the new one again. After each step both read the same members, the same
messages and the photo's bytes, and one more message goes each way in both rooms.
"""
from __future__ import annotations

import base64
import hashlib
import os
import sys
import time
from typing import Any, Dict, List

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fm_first_message as fm  # noqa: E402
from ciris_harness.server.ext.media_scenarios import found_room  # noqa: E402
from ciris_harness.server.scenarios import Ctx  # noqa: E402

PHOTO = hashlib.shake_256(b"a photo").digest(150_000)


def _members(n: Any, room: str) -> List[str]:
    st, j = n.api("GET", "/v1/communities")
    for c in (j or {}).get("communities", []) if isinstance(j, dict) else []:
        if c.get("community_id") == room:
            return [str(c.get("member_count")), str(sorted((c.get("duty_holders") or {}).get("moderate") or [])), str(c.get("my_key_id") is not None)]
    return ["not listed"]


def _photo(n: Any, room: str, row: str) -> bool:
    st, f = n.api("GET", f"/v1/chat/{room}/files/{row}")
    return st == 200 and base64.b64decode(f.get("data_base64") or "") == PHOTO


def _look(nodes: List[Any], rooms: Dict[str, str], photos: Dict[str, str]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for name, room in rooms.items():
        for n in nodes:
            ms = n.messages(room)
            out[f"{name}/{n.name}"] = {"members": _members(n, room), "messages": len([m for m in ms if m.get("status") == "live"]),
                                       "unopened": sum(1 for m in ms if m.get("unopened_reason")), "photo": _photo(n, room, photos[name])}
    return out


def stage_rooms_from_before(ctx: Ctx) -> None:
    a, b = ctx.pair()
    old, new = b.binary, os.environ["CIRIS_HARNESS_NEWER_BIN"]
    rooms = {"chat": ctx.values["room"], "group": found_room(ctx, "before", [a, b])}
    photos: Dict[str, str] = {}
    for name, room in rooms.items():
        for i in range(4):
            fm._one(ctx, a if i % 2 else b, b if i % 2 else a, room, f"{name} before {i}")
        st, r = a.api("POST", f"/v1/chat/{room}/files", {"name": "photo.jpg", "format": "image/jpeg",
                                                       "data_base64": base64.b64encode(PHOTO).decode()})
        assert st in (200, 201), r
        photos[name] = r["attestation_id"]
        t = time.monotonic()
        while not _photo(b, room, photos[name]) and time.monotonic() - t < 90:
            time.sleep(0.5)
    want = _look([a, b], rooms, photos)
    ctx.step("rooms:before", state=want)
    bad = [k for k, v in want.items() if v["members"][0] != "2" or not v["photo"] or v["unopened"]]
    if bad:
        ctx.step.fail("rooms:before_NOT", f"the premise does not hold: {bad}", [a, b], r"room|refus")
        return
    for label, who, binary in (("both_new", [a, b], new), ("bob_back", [b], old), ("both_new_again", [b], new)):
        for n in who:
            n.stop()
            n.binary = binary
        up = {n.name: n.start(health_timeout=ctx.args.ready_wait) for n in who}
        t0 = time.monotonic()
        got = _look([a, b], rooms, photos)
        read_s = round(time.monotonic() - t0, 1)
        same = {k: got[k] == want[k] for k in want}
        went: Dict[str, Any] = {}
        for name, room in rooms.items():
            for src, dst in ((a, b), (b, a)):
                one = fm._one(ctx, src, dst, room, f"{name} {label} from {src.name}")
                went[f"{name} {src.name}->{dst.name}"] = one["secs"] if one["read"] else f"NOT READ ({one['status']})"
        ctx.step(f"rooms:{label}", proves="the same members, messages and files as before, and both rooms go on",
                 up_secs=up, read_secs=read_s, same=same, went=went, state=got if not all(same.values()) else None)
        if not all(same.values()) or any(isinstance(x, str) for x in went.values()):
            ctx.step.fail(f"rooms:{label}_NOT", "something is missing after the change of version", [a, b],
                          r"founding|unheld|seat|roster|refus|migrat|panick")
        want = _look([a, b], rooms, photos)


STAGES = {"rooms_from_before": stage_rooms_from_before}
SCENARIOS = {"rooms_from_before": ("pair-via-canonical", ["boot", "claim", "contact_request", "codes_chat", "rooms_from_before"])}
PLANS = {"rooms_from_before": "a chat and a group made by the version before, on the new one, back, and forward again"}
