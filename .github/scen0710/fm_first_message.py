"""How long the first message takes after a node's restart (CIRISEdge#1211).

Seen by the Client on 2026-12-23: 19.3 s for the first message after a restart,
3 to 4 s for the next ones; and by the Agent when two people send at the same
instant. 20 s is how long a node waits for a row before it asks again.

`first_after_restart`: `CIRIS_HARNESS_TIMES` (8) times the sender's node, then
the reader's, then neither (both send at once) and each message is timed. Of
each message the record holds: when it was sent, when it was read, and what
the mesh counters of both nodes moved by in between. It judges only against
`CIRIS_HARNESS_FIRST_S` (15 s).
"""
from __future__ import annotations

import os
import re
import threading
import time
from typing import Any, Dict, List, Tuple

from ciris_harness.server import topology
from ciris_harness.server.mesh import MeshError, Node
from ciris_harness.server.scenarios import Ctx, _reads

PATTERNS = r"link|want|restart|mesh started|room key|grant|epoch"


def _counters(n: Node) -> Dict[str, float]:
    st, b = n.api("GET", "/v1/federation/metrics")
    out: Dict[str, float] = {}

    def walk(o: Any) -> None:
        if isinstance(o, dict):
            for k, v in o.items():
                if isinstance(v, (int, float)) and not isinstance(v, bool) and str(k).startswith("mesh_"):
                    out[str(k)] = max(out.get(str(k), 0), v)
                else:
                    walk(v)
    walk((b or {}).get("data") if isinstance(b, dict) else None)
    return out


def _moved(a: Dict[str, float], b: Dict[str, float]) -> Dict[str, float]:
    return {k: v - a.get(k, 0) for k, v in sorted(b.items()) if v != a.get(k, 0)}


def _one(ctx: Ctx, src: Node, dst: Node, room: str, text: str, limit: float = 90.0) -> Dict[str, Any]:
    before = (_counters(src), _counters(dst))
    sent_at = time.strftime("%H:%M:%S", time.gmtime()) + f".{int(time.time() * 1000) % 1000:03d}Z"
    t0 = time.monotonic()
    st, body = src.api("POST", f"/v1/chat/{room}/messages", {"body": text})
    posted = time.monotonic() - t0
    while _reads(dst, room, text) is None:
        if time.monotonic() - t0 > limit:
            break
        time.sleep(0.2)
    took = round(time.monotonic() - t0, 1)
    return {"from": src.name, "to": dst.name, "status": st, "sent_at": sent_at, "post_s": round(posted, 1), "secs": took,
            "read": _reads(dst, room, text) is not None,
            "sender_moved": _moved(before[0], _counters(src)), "reader_moved": _moved(before[1], _counters(dst))}


def stage_first(ctx: Ctx) -> None:
    a, b = ctx.pair()
    room = ctx.values["room"]
    times, bar = int(os.environ.get("CIRIS_HARNESS_TIMES", "8")), float(os.environ.get("CIRIS_HARNESS_FIRST_S", "15"))
    all_: List[Tuple[str, Dict[str, Any]]] = []
    for i in range(times):
        for label, down, src, dst in (("sender_restarted", a, a, b), ("reader_restarted", b, a, b)):
            down.stop()
            up = down.start(health_timeout=ctx.args.ready_wait)
            got = _one(ctx, src, dst, room, f"{label} {i}")
            all_.append((label, got))
            ctx.step(f"first:{label}:{i}", up_secs=up, **got)
        got2: List[Dict[str, Any]] = []
        both = [threading.Thread(target=lambda s=s, d=d: got2.append(_one(ctx, s, d, room, f"both {i} {s.name}"))) for s, d in ((a, b), (b, a))]
        [t.start() for t in both]
        [t.join() for t in both]
        for g in got2:
            all_.append(("both_at_once", g))
            ctx.step(f"first:both:{i}:{g['from']}", **g)
    table = {k: sorted(g["secs"] for l, g in all_ if l == k) for k in ("sender_restarted", "reader_restarted", "both_at_once")}
    ctx.step("first:table", proves="seconds from the send to the read, sorted", **table)
    slow = [(l, g["sent_at"], g["from"], g["secs"]) for l, g in all_ if g["secs"] > bar]
    if slow:
        ctx.step.fail("first:slow", f"a message took longer than {bar:.0f} s", [a, b], PATTERNS, slow=slow)


def _grep(n: Node, text: str) -> List[str]:
    with open(n.log_path, errors="replace") as f:
        return [re.sub(r"\x1b\[[0-9;]*m", "", x)[:200] for x in f if text in x]


def stage_through_the_move(ctx: Ctx) -> None:
    """A message each way every second while the link goes from the canonical to
    a direct path (the reader's node restarts first, so the link is new)."""
    a, b = ctx.pair()
    room = ctx.values["room"]
    times, secs, bar = int(os.environ.get("CIRIS_HARNESS_TIMES", "3")), 40, float(os.environ.get("CIRIS_HARNESS_FIRST_S", "15"))
    slow_all: List[Any] = []
    for r in range(times):
        moved = {n.name: len(_grep(n, "direct link ESTABLISHED")) for n in (a, b)}
        b.stop()
        b.start(health_timeout=ctx.args.ready_wait)
        before = {n.name: _counters(n) for n in (a, b)}
        sent: Dict[str, float] = {}
        read: Dict[str, float] = {}
        done = threading.Event()

        def watch(n: Node, r: int = r) -> None:
            while not done.is_set():
                for m in n.messages(room):
                    t = m.get("body")
                    if isinstance(t, str) and t.startswith(f"move {r} ") and not t.endswith(n.name) and t not in read:
                        read[t] = time.time()
                time.sleep(0.2)
        ws = [threading.Thread(target=watch, args=(n,)) for n in (a, b)]
        [w.start() for w in ws]
        for i in range(secs):
            for n in (a, b):
                t = f"move {r} {i} {n.name}"
                sent[t] = time.time()
                n.api("POST", f"/v1/chat/{room}/messages", {"body": t})
            time.sleep(max(0.0, 1.0 - (time.time() - sent[t])))
        end = time.time() + 45
        while len(read) < len(sent) and time.time() < end:
            time.sleep(0.5)
        done.set()
        [w.join() for w in ws]
        took = {t: round(read[t] - sent[t], 1) if t in read else None for t in sent}
        slow = [(t, time.strftime("%H:%M:%S", time.gmtime(sent[t])), s) for t, s in took.items() if s is None or s > 5]
        slow_all += [x for x in slow if x[2] is None or x[2] > bar]
        got = sorted(s for s in took.values() if s is not None)
        ctx.step(f"move:{r}", proves="every message sent while the link moves to a direct path is read soon", sent=len(sent), read=len(read),
                 median_s=got[len(got) // 2] if got else None, worst_s=got[-1] if got else None, over_5s=slow,
                 direct_up={n.name: _grep(n, "direct link ESTABLISHED")[moved[n.name]:] for n in (a, b)},
                 moved={n.name: {k: v for k, v in _moved(before[n.name], _counters(n)).items()
                                 if any(w in k for w in ("want", "repl_skipped", "path_changed", "row_received", "direct"))} for n in (a, b)})
    if slow_all:
        ctx.step.fail("move:slow", f"a message took longer than {bar:.0f} s, or never came", [a, b], PATTERNS, slow=slow_all[:12])


def stage_distance(ctx: Ctx) -> None:
    """`CIRIS_HARNESS_DELAY_MS` (20) one way on each person's connection to the
    canonical: the two are four of them apart, there and back."""
    d = float(os.environ.get("CIRIS_HARNESS_DELAY_MS", "20"))
    for n in ctx.pair():
        for w in ctx.mesh.wires[n.name]:
            w.impair(delay_ms=d)
    ctx.step("first:distance", one_way_ms=d, round_trip_ms=4 * d)


def stage_prefill(ctx: Ctx) -> None:
    """The room already holds `CIRIS_HARNESS_PREFILL` (500) messages on both sides."""
    a, b = ctx.pair()
    room, n = ctx.values["room"], int(os.environ.get("CIRIS_HARNESS_PREFILL", "500"))
    t0 = time.monotonic()
    for i in range(n):
        st, _ = (a if i % 2 else b).api("POST", f"/v1/chat/{room}/messages", {"body": f"earlier {i}"})
        if st not in (200, 201):
            raise MeshError(f"message {i}: {st}")
    wrote = time.monotonic() - t0
    while time.monotonic() - t0 < 600 and not (_reads(b, room, f"earlier {n - 1}") and _reads(a, room, f"earlier {n - 2}")
                                             and min(len(a.messages(room)), len(b.messages(room))) >= n):
        time.sleep(1)
    ctx.step("first:prefilled", messages=n, wrote_s=round(wrote), both_hold_s=round(time.monotonic() - t0),
             held=[len(a.messages(room)), len(b.messages(room))])
    time.sleep(10)


def stage_fill_stores(ctx: Ctx) -> None:
    """Both people's stores hold `CIRIS_HARNESS_MADE_ROWS` too: a device in use."""
    from pathlib import Path
    import importlib.util
    import sys
    f = Path(__file__).resolve().parent / "seats_scenarios.py"
    spec = importlib.util.spec_from_file_location("_first_seats", f)
    seats = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = seats
    spec.loader.exec_module(seats)
    who = os.environ.get("CIRIS_HARNESS_FILL_WHO", "both")
    for n in ctx.pair():
        if who not in ("both", n.name):
            continue
        n.stop()
        got = seats._put(seats._store(n), seats._made(ctx))
        n.start(health_timeout=max(ctx.args.ready_wait, 300))
        ctx.step(f"first:filled:{n.name}", statements=got)
    time.sleep(float(os.environ.get("CIRIS_HARNESS_SETTLE_S", "60")))


STAGES = {"first_after_restart": stage_first, "through_the_move": stage_through_the_move, "fill_stores": stage_fill_stores, "prefill": stage_prefill, "distance": stage_distance}
FAR = {"name": "pair-far", "nodes": [{"id": "canonical", "canonical": True, "claim": True}, {"id": "alice", "hidden": True, "wired": True},
                                     {"id": "bob", "hidden": True, "wired": True}]}
topology.BUILTIN.setdefault("pair-far", {k: v for k, v in FAR.items() if k != "name"})
SCENARIOS: Dict[str, Tuple[str, List[str]]] = {
    # Set CIRIS_DIRECT_LINK_FACILITATOR=off, or the direct path goes round the wires.
    "first_after_restart_far": ("pair-far", ["boot", "claim", "contact_request", "codes_chat", "prefill", "distance", "first_after_restart"]),
    "first_after_restart": ("pair-via-canonical", ["boot", "claim", "contact_request", "codes_chat", "first_after_restart"]),
    "first_after_restart_hidden": ("pair-hidden-via-canonical", ["boot", "claim", "contact_request", "codes_chat", "first_after_restart"]),
    "first_after_restart_full": ("pair-via-canonical", ["boot", "claim", "contact_request", "codes_chat", "fill_stores", "first_after_restart"]),
    "first_after_restart_long_chat": ("pair-via-canonical", ["boot", "claim", "contact_request", "codes_chat", "prefill", "first_after_restart"]),
    "messages_through_the_move": ("pair-hidden-via-canonical", ["boot", "claim", "contact_request", "codes_chat", "through_the_move"]),
}
PLANS = {"first_after_restart": "the first message after either side's restart, and two sent at once, timed with the counters of both nodes"}
