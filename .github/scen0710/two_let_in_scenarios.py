"""Two people are let into one private room at the same moment (CIRISServer#1124): does everybody read everybody?

Alice and Bob sit in a room. In one instant Alice invites Carol and Bob invites Dave (or Alice invites both), and both
accept in one instant. Then the room has two heads for a while, and a key grant made on the wrong one leaves a newcomer
in the room who can't read. Measured: until all four count four members, and until each reads each one's message.
"""
from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor

from ciris_harness.server.ext.media_scenarios import _invited, _member_count, found_room, voice_pending
from ciris_harness.server.scenarios import Ctx, _reads

ROUNDS = (("two_inviters", 0), ("one_inviter", 0), ("two_inviters", 1), ("one_inviter", 1))


def stage_two_let_in(ctx: Ctx) -> None:
    by = {n.name: n for n in ctx.mesh.people}
    a, b, c, d = by["alice"], by["bob"], by["carol"], by["dave"]
    everybody, bad = [a, b, c, d], []
    for how, k in ROUNDS:
        tag = f"two_let_in:{how}:{k}"
        room = found_room(ctx, tag, [a, b])
        second = b if how == "two_inviters" else a
        with ThreadPoolExecutor(8) as pool:
            t0 = time.monotonic()
            inv = list(pool.map(lambda p: p[0].api("POST", f"/v1/communities/{room}/members", {"key_id": p[1].person})[0],
                                [(a, c), (second, d)]))
            while not (_invited(c, room) and _invited(d, room)) and time.monotonic() - t0 < 60:
                voice_pending(ctx, tag, room, [a, b])
                time.sleep(0.3)
            acc = list(pool.map(lambda n: n.api("POST", f"/v1/self/invites/{room}/accept", {})[0], [c, d]))
            t1 = time.monotonic()
            counts = {}
            while time.monotonic() - t1 < 120:
                voice_pending(ctx, tag, room, [a, b])
                counts = {n.name: _member_count(n, room) for n in everybody}
                if all(v == 4 for v in counts.values()):
                    break
                time.sleep(0.5)
            seated = round(time.monotonic() - t1, 1)
            t2 = time.monotonic()
            texts = {n.name: f"{tag} from {n.name}" for n in everybody}
            sent = list(pool.map(lambda n: n.api("POST", f"/v1/chat/{room}/messages", {"body": texts[n.name]})[0], everybody))
            open_, read = {(x.name, y.name) for x in everybody for y in everybody if x is not y}, {}
            while open_ and time.monotonic() - t2 < 90:
                for x, y in sorted(open_):
                    if _reads(by[y], room, texts[x]) is not None:
                        open_.discard((x, y))
                        read[f"{x}>{y}"] = round(time.monotonic() - t2, 1)
                time.sleep(0.3)
        ok = all(v == 4 for v in counts.values()) and not open_
        ctx.step(f"{tag}:said", proves="all four count four, and each reads each one's first message", ok=ok, invited=inv,
                 accepted=acc, seated_s=seated, counts=counts, sent=sent, slowest_read_s=max(read.values(), default=None),
                 never_read=sorted(f"{x}>{y}" for x, y in open_))
        if not ok:
            bad.append(tag)
    if bad:
        ctx.step.fail("two_let_in_NOT", f"not everybody reads everybody: {bad}", everybody, r"grant|head|mint|epoch|accept")


STAGES = {"two_let_in": stage_two_let_in}
SCENARIOS = {"two_let_in": ("quad-codes-only", ["boot", "claim", "codes", "two_let_in"])}
PLANS = {"two_let_in": "two people let into one private room at the same moment: everybody reads everybody"}
