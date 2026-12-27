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

#: Who sits in the room at the start, and who invites whom in one instant.
ROUNDS = (
    ("a_member_invites", "ab", ("bc",)),
    ("one_inviter", "ab", ("ac", "ad")),
    ("founder_invites_three", "a", ("ab", "ac", "ad")),
    ("two_inviters", "ab", ("ac", "bd")),
    ("a_member_invites_two", "ab", ("bc", "bd")),
    ("invited_twice", "ab", ("ac", "ac")),
)


def _states(by, room, invites):
    """What the inviters' lists say about each one invited."""
    out = {}
    for x in {p[0] for p in invites}:
        st, body = by[x].api("GET", f"/v1/communities/{room}/invites")
        for i in (body or {}).get("invites", []) if st == 200 and isinstance(body, dict) else []:
            who = next((n.name for n in by.values() if n.person == i.get("invitee_key_id")), "?")
            out[f"{by[x].name}:{who}"] = i.get("state", "") + ("+lapsed" if i.get("accepted_lapsed") else "")
    return out


def stage_two_let_in(ctx: Ctx) -> None:
    by = {n.name[0]: n for n in ctx.mesh.people}
    bad = []
    for how, start, invites in ROUNDS:
        tag = f"two_let_in:{how}"
        room = found_room(ctx, tag, [by[x] for x in start])
        new = [by[x] for x in dict.fromkeys(p[1] for p in invites)]
        everybody = [by[x] for x in start] + new
        want = len(everybody)
        with ThreadPoolExecutor(8) as pool:
            t0 = time.monotonic()
            inv = list(pool.map(lambda p: by[p[0]].api("POST", f"/v1/communities/{room}/members", {"key_id": by[p[1]].person})[0], invites))
            seen = {}
            while len(seen) < len(new) and time.monotonic() - t0 < 60:
                for n in new:
                    if n.name not in seen and _invited(n, room):
                        seen[n.name] = round(time.monotonic() - t0, 1)
                time.sleep(0.3)
            acc = list(pool.map(lambda n: n.api("POST", f"/v1/self/invites/{room}/accept", {})[0], new))
            t1, counts, reached, said = time.monotonic(), {}, {}, {}
            while time.monotonic() - t1 < 180:
                # Whoever is in agrees to what they are asked, as people would.
                voice_pending(ctx, tag, room, [n for n in everybody if (_member_count(n, room) or 0) > 0])
                counts = {n.name: _member_count(n, room) for n in everybody}
                for n, v in counts.items():
                    if v == want:
                        reached.setdefault(n, round(time.monotonic() - t1, 1))
                for k, v in _states(by, room, invites).items():
                    if not said.setdefault(k, []) or said[k][-1] != v:
                        said[k].append(v)
                if len(reached) == want:
                    break
                time.sleep(0.5)
            t2 = time.monotonic()
            texts = {n.name: f"{tag} from {n.name}" for n in everybody}
            sent = list(pool.map(lambda n: n.api("POST", f"/v1/chat/{room}/messages", {"body": texts[n.name]})[0], everybody))
            named = {n.name: n for n in everybody}
            open_, read = {(x, y) for x in named for y in named if x != y}, {}
            while open_ and time.monotonic() - t2 < 90:
                for x, y in sorted(open_):
                    if _reads(named[y], room, texts[x]) is not None:
                        open_.discard((x, y))
                        read[f"{x}>{y}"] = round(time.monotonic() - t2, 1)
                time.sleep(0.3)
        ok = all(v == want for v in counts.values()) and not open_
        ctx.step(f"{tag}:said", proves="all count all, and each reads each one's first message", ok=ok, invited=inv, accepted=acc,
                 list_says=said, invitation_s=seen, seated_s=reached, counts=counts, sent=sent, slowest_read_s=max(read.values(), default=None),
                 never_read=sorted(f"{x}>{y}" for x, y in open_))
        if not ok:
            bad.append(tag)
    if bad:
        ctx.step.fail("two_let_in_NOT", f"not everybody reads everybody: {bad}", list(by.values()), r"grant|head|mint|epoch|accept")


STAGES = {"two_let_in": stage_two_let_in}
SCENARIOS = {"two_let_in": ("quad-codes-only", ["boot", "claim", "codes", "two_let_in"])}
PLANS = {"two_let_in": "two people let into one private room at the same moment: everybody reads everybody"}
