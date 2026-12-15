"""Continuous call media around room events (the 0.7.1 MLS baseline).

Each scenario puts a paced stream (`harness/native/mediastream.py`) on every
caller's frames socket, marks the instant of a room event, and reports the
numbers before and after it: delivery, on-time, latency, freezes, the media
gap at the event and the time until delivery recovers. Run on the released
0.7.0 binary (room keys, not MLS) they are the baseline the MLS candidate is
measured against.

BARS. Steady state on an unimpaired loopback mesh: delivery >= 99 %, on-time
(latency < 800 ms) >= 99 %, no freeze. The same bars hold in the window
before every event. At an event the gap and the recovery are RECORDED; a
step fails only above the ceiling it states (`GAP_CEILING_MS`,
`RECOVERY_CEILING_S`, ...), which is set wide: the number is the point.

A CALL OF THREE IS AUDIO ONLY: the node publishes video only while the call
has two people (`VIDEO_MAX_PEOPLE` = 2, src/call_routes.rs), so every
scenario whose call reaches three streams audio alone; a call of two streams
audio and video.

HANDSHAKE BYTES. Around each event every node's counters are read
(`GET /v1/federation/metrics`): the replication row bytes edge counts
(`mesh_row_served_bytes`, `mesh_row_received_bytes`), row, accord and mail
counts, and the node process's TCP bytes (`ss`, which include the media).
0.7.0 has no byte counter for sealed mail envelopes (the invitation, the
answer) nor for media, so the event's non-media bytes are the row bytes
plus what the TCP bytes show beyond the stream; each step says so.
"""
from __future__ import annotations

import json
import os
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from ..mesh import MeshError, Node, wait_for
from .. import mediastream as ms
from ..scenarios import (Ctx, _invited, _people, _reads, _ringing, _tcp_bytes, stage_boot, stage_claim)

# ── bars ────────────────────────────────────────────────────────────────────

STEADY_DELIVERY_PCT = 99.0
STEADY_ON_TIME_PCT = 99.0
# Ceilings at an event: generous, so the baseline is recorded, not judged.
GAP_CEILING_MS = 5000.0
RECOVERY_CEILING_S = 15.0
FIRST_FRAME_CEILING_MS = 15000.0
RESTART_BACK_CEILING_S = 90.0

STEADY_SECS = float(os.environ.get("HARNESS_STREAM_SECS", "60"))
BEFORE_S = 15.0
AFTER_S = 25.0


# ── the call and its streams ────────────────────────────────────────────────


class Call:
    """The members of one room's call, each with a stream on its socket."""

    def __init__(self, ctx: Ctx, room: str) -> None:
        self.ctx, self.room = ctx, room
        self.trace = ms.Trace()
        self.members: Dict[str, ms.Member] = {}
        self.nodes: Dict[str, Node] = {}
        self.call_id: Optional[str] = None
        # (monotonic, counters) when the window before an event opened: the
        # stream's own rate of TCP bytes, so an event's excess can be read.
        self.base: Optional[Tuple[float, Dict[str, Dict[str, int]]]] = None

        self.base_end: Optional[float] = None

    def baseline(self, nodes: List[Node]) -> None:
        self.base = (time.monotonic(), counters(nodes))

    def before_event(self, nodes: List[Node]) -> Dict[str, Dict[str, int]]:
        """The counters just before an event (and the end of the baseline)."""
        self.base_end = time.monotonic()
        return counters(nodes)

    def join(self, n: Node, video: bool, ring: bool = False) -> Dict[str, Any]:
        body: Dict[str, Any] = {"video": video}
        if ring:
            body["alert"] = "ring"
        st, j = n.api("POST", f"/v1/chat/{self.room}/call", body)
        if st != 200 or not isinstance(j, dict):
            raise MeshError(f"{n.name}: join answered {st}: {str(j)[:300]}")
        return j

    def stream(self, n: Node, shape: ms.Shape, name: Optional[str] = None) -> ms.Member:
        """Open n's frames socket and start its sender and receiver."""
        name = name or n.name
        sock = ms.MediaSocket(n.url, self.room, n.token)
        m = ms.Member(self.trace, name, sock, shape)
        self.members[name], self.nodes[name] = m, n
        m.start()
        return m

    def stop(self, name: str) -> None:
        m = self.members.get(name)
        if m:
            m.stop()

    def close(self) -> None:
        for name, m in self.members.items():
            m.stop()
        for name, n in self.nodes.items():
            if n.proc is not None:
                n.api("DELETE", f"/v1/chat/{self.room}/call")

    def starts(self) -> Dict[str, int]:
        return {k: m.started_ns for k, m in self.members.items()}

    def hearing(self, pairs: List[Tuple[str, str]], media: str = "audio") -> bool:
        """Every (rx, tx) pair has received at least one frame of `media`."""
        got = set(self.trace.streams())
        return all((rx, tx, media) in got for rx, tx in pairs)

    def wait_hearing(self, pairs: List[Tuple[str, str]], timeout: float, media: str = "audio") -> Optional[float]:
        t0 = time.monotonic()
        try:
            wait_for("every member to hear every other", lambda: self.hearing(pairs, media) or None, timeout, every=0.2)
            return round(time.monotonic() - t0, 1)
        except MeshError:
            return None

    def member_stats(self) -> Dict[str, Dict[str, Any]]:
        return {k: {**m.stats, "ended": m.ended} for k, m in self.members.items()}


def ring_and_answer(ctx: Ctx, call: Call, nodes: List[Node], video: bool, tag: str) -> str:
    """The first rings, each other waits for the ring and answers; all land
    in one call."""
    wait = min(ctx.args.arrive_wait, 90)
    first = nodes[0]
    j = call.join(first, video, ring=True)
    call.call_id = j.get("call_id")
    for n in nodes[1:]:
        try:
            wait_for(f"{n.name} to hear the ring", lambda n=n: _ringing(n, call.room), wait, every=0.5)
        except MeshError:
            ctx.step.fail(f"{tag}:ring_NOT:{n.name}", "the ring never arrived", nodes, r"ring|call")
            raise
        jn = call.join(n, video)
        if jn.get("call_id") != call.call_id:
            ctx.step.fail(f"{tag}:answer_NOT:{n.name}", "the answer did not land in the ringing call", nodes,
                          r"call: (joined|ringing)|opened", call_id=str(jn.get("call_id"))[:12])
            raise MeshError(f"{n.name} is not in the call")
    ctx.step(f"{tag}:call", proves="the first member rings, the others answer into the same call",
             members=[n.name for n in nodes], video=video, call_id=str(call.call_id)[:16])
    return call.call_id or ""


def pairs_of(names: List[str]) -> List[Tuple[str, str]]:
    return [(a, b) for a in names for b in names if a != b]


def among(names: List[str]) -> Callable[[Tuple[str, str, str]], bool]:
    s = set(names)
    return lambda k: k[0] in s and k[1] in s


def _compact(stats: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    """The per-stream numbers a step shows."""
    keep = ("sent", "received", "delivery_pct", "on_time_pct", "p50_ms", "p95_ms", "p99_ms", "freezes",
            "freeze_ms", "longest_gap_ms", "lost_gaps", "duplicated", "reordered", "keyframes_sent",
            "keyframes_received")
    return {k: {f: v.get(f) for f in keep if f in v} for k, v in stats.items()}


def steady_bar(ctx: Ctx, name: str, per: Dict[str, Dict[str, Any]], nodes: List[Node], what: str) -> bool:
    """The steady-state bar over `per` (streams that carried frames)."""
    live = {k: v for k, v in per.items() if v.get("sent")}
    tot = ms.Trace.total(live)
    bad = {k: {"delivery_pct": v["delivery_pct"], "on_time_pct": v["on_time_pct"], "freezes": v["freezes"]}
           for k, v in live.items()
           if (v["delivery_pct"] or 0) < STEADY_DELIVERY_PCT or (v["on_time_pct"] or 0) < STEADY_ON_TIME_PCT
           or v["freezes"]}
    ctx.step(name, proves=f"{what}: every stream delivers >= {STEADY_DELIVERY_PCT:g} % and >= "
             f"{STEADY_ON_TIME_PCT:g} % on time (< {ms.ON_TIME_MS:g} ms), with no freeze (video gap >= 200 ms, "
             "audio gap >= 100 ms)", total=tot, streams=_compact(live), ok=not bad and bool(live))
    if bad or not live:
        ctx.step.fail(name + "_NOT", f"{what}: a stream fell short of the steady bar", nodes,
                      r"call|leg|media|queue|shed|bitrate", short=bad, streams=len(live))
        return False
    return True


# ── counters around an event ────────────────────────────────────────────────

_COUNTERS = ("mesh_row_served_bytes", "mesh_row_received_bytes", "mesh_row_served", "mesh_row_received",
             "mesh_accord_object_sent", "mesh_accord_object_received", "mesh_accord_row_sent",
             "mesh_accord_row_received", "mesh_mail_delivered", "mesh_want_ids_sent", "mesh_want_ids_received",
             "mesh_media_queue_full")


def counters(nodes: List[Node]) -> Dict[str, Dict[str, int]]:
    out: Dict[str, Dict[str, int]] = {}
    for n in nodes:
        if n.proc is None:
            continue
        st, m = n.api("GET", "/v1/federation/metrics", token=None)
        tot = ((m or {}).get("data") or {}).get("metrics_totals") or {} if st == 200 else {}
        row = {k: int(tot.get(k, 0)) for k in _COUNTERS}
        try:
            row["tcp_in"], row["tcp_out"] = _tcp_bytes(n.proc.pid)
        except Exception:  # noqa: BLE001
            pass
        out[n.name] = row
    return out


def counters_delta(a: Dict[str, Dict[str, int]], b: Dict[str, Dict[str, int]]) -> Dict[str, Dict[str, int]]:
    return {n: {k: b[n].get(k, 0) - a.get(n, {}).get(k, 0) for k in b[n] if b[n].get(k, 0) - a.get(n, {}).get(k, 0)}
            for n in b}


def tcp_excess(call: Call, before: Dict[str, Dict[str, int]], after: Dict[str, Dict[str, int]],
               secs: float) -> Dict[str, Dict[str, int]]:
    """Per node: TCP bytes since `before` less `secs` (the time since
    `before`) at the rate of the window before (Call.base to `before`). Media that stopped (a member who
    left) shows as a negative excess."""
    if call.base is None:
        return {}
    t_base, base = call.base
    span = max(0.001, call.base_end - t_base) if call.base_end else None
    out: Dict[str, Dict[str, int]] = {}
    for n, row in after.items():
        if n not in base or n not in before or span is None:
            continue
        e = {}
        for k in ("tcp_in", "tcp_out"):
            if k in row and k in before[n] and k in base[n]:
                rate = (before[n][k] - base[n][k]) / span
                e[k] = int(row[k] - before[n][k] - rate * secs)
        out[n] = e
    return out


def media_bytes(call: Call, t0: int, t1: int) -> Dict[str, int]:
    """Payload bytes each member's sender put on its socket in [t0, t1)
    (from the sent record and the shape)."""
    out = {}
    with call.trace.lock:
        for (tx, media), xs in call.trace.sent.items():
            m = call.members.get(tx)
            if not m:
                continue
            sh = m.shape
            for s in xs:
                if t0 <= s.t < t1:
                    size = sh.audio_bytes if s.kind == ms.KIND_AUDIO else (
                        sh.key_bytes if s.kind == ms.KIND_KEY else sh.video_bytes)
                    out[tx] = out.get(tx, 0) + size
    return out


HANDSHAKE_NOTE = ("non-media bytes: mesh_row_*_bytes are edge's replication row bytes; no 0.7.0 counter "
                  "separates sealed mail envelopes (invitation, answer, removal notices) or media from "
                  "other link bytes; tcp_* are the node's whole TCP bytes: its mesh links AND the harness's frames sockets "
                  "(the stream both ways, payload in media_payload*)")


def event_report(ctx: Ctx, call: Call, tag: str, mark: str, nodes: List[Node], before: Dict[str, Dict[str, int]],
                 remaining: List[str], gap_of: Optional[List[str]] = None, before_s: float = BEFORE_S,
                 after_s: float = AFTER_S) -> Dict[str, Any]:
    """The numbers around `mark` for the members in `remaining`, the bar on
    the window before it, the gap and recovery against their ceilings, and
    the counters' delta (taken now)."""
    after_c = counters(nodes)
    a = call.trace.around(mark, before_s, after_s, only=among(remaining), starts=call.starts())
    t = call.trace.marks[mark]
    pre = {k: v for k, v in a["before"].items() if v.get("sent")}
    steady_bar(ctx, f"{tag}:before", pre, nodes, f"the {before_s:g} s before {mark}")
    keys = gap_of if gap_of is not None else list(a["gap_ms"])
    gaps = {k: a["gap_ms"].get(k) for k in keys}
    rec = {k: a["recovery_s"].get(k) for k in keys}
    worst_gap = max([g for g in gaps.values() if g is not None], default=None)
    worst_rec = None if any(r is None for r in rec.values()) else max(rec.values(), default=0.0)
    over = (worst_gap is None or worst_gap > GAP_CEILING_MS or worst_rec is None or worst_rec > RECOVERY_CEILING_S)
    ctx.step(f"{tag}:at_event", proves=f"media across {mark}: the longest silence per stream that spans or "
             f"follows the mark (ceiling {GAP_CEILING_MS:g} ms), and seconds until on-time delivery is back "
             f"within 2 points of the window before (1 s buckets; ceiling {RECOVERY_CEILING_S:g} s)",
             gap_ms=gaps, worst_gap_ms=worst_gap, recovery_s=rec, worst_recovery_s=worst_rec,
             after_total=a["after_total"], after=_compact({k: v for k, v in a["after"].items() if v.get("sent")}),
             ok=not over)
    if over:
        ctx.step.fail(f"{tag}:at_event_NOT", f"the media gap or recovery at {mark} is over its ceiling, or a "
                      "stream never came back", nodes, r"call|leg|media|epoch|key|roster|binding",
                      worst_gap_ms=worst_gap, worst_recovery_s=worst_rec)
    delta = counters_delta(before, after_c)
    excess = tcp_excess(call, before, after_c, time.monotonic() - (call.base_end or time.monotonic()))
    ctx.step(f"{tag}:bytes", proves="what the event cost each node beyond the stream: counters from just before "
             "the event to the end of the after-window; tcp_excess is that window's TCP bytes less the same "
             "length at the rate measured over the window before the event", delta=delta, tcp_excess=excess,
             media_payload_after=media_bytes(call, t, t + int(after_s * 1e9)), note=HANDSHAKE_NOTE)
    return a


def stream_for(secs: float) -> None:
    time.sleep(secs)


# ── room helpers ────────────────────────────────────────────────────────────


def _member_count(n: Node, room: str) -> Optional[int]:
    st, row = n.api("GET", f"/v1/communities/{room}")
    if st != 200 or not isinstance(row, dict):
        return None
    row = row if row.get("community_id") else row.get("data", {})
    return row.get("member_count")


def _roster(n: Node, room: str) -> Optional[Dict[str, str]]:
    """key_id -> person ("" when this node has not resolved it)."""
    st, row = n.api("GET", f"/v1/communities/{room}")
    if st != 200 or not isinstance(row, dict):
        return None
    return {m.get("key_id") or "": m.get("person") or "" for m in row.get("members") or []}


def persons_step(ctx: Ctx, tag: str, room: str, nodes: List[Node], wait: float) -> None:
    """Every node names every member's person (a member whose person a node
    has not resolved is listed with person null: its binding did not open
    there). Waits up to `wait`."""
    t0 = time.monotonic()
    seen: Dict[str, Any] = {}
    while True:
        seen = {n.name: _roster(n, room) or {} for n in nodes}
        unresolved = {k: [key[-8:] for key, p in v.items() if not p] for k, v in seen.items()}
        if not any(unresolved.values()) or time.monotonic() - t0 > wait:
            break
        time.sleep(1)
    ok = not any(unresolved.values())
    ctx.step(f"{tag}:persons", proves="every node names the person of every member it lists", ok=ok,
             secs=round(time.monotonic() - t0, 1), unresolved=unresolved)
    if not ok:
        ctx.step.fail(f"{tag}:persons_NOT", "a node lists a member whose person it never resolved (the member's "
                      "binding never opened there)", nodes, r"binding|carried row|did not open",
                      unresolved=unresolved)


def _key_of(n: Node, room: str, person: str) -> Optional[str]:
    st, row = n.api("GET", f"/v1/communities/{room}")
    for m in (row or {}).get("members") or [] if st == 200 and isinstance(row, dict) else []:
        if m.get("person") == person:
            return m.get("key_id")
    return None


def voice_pending(ctx: Ctx, tag: str, room: str, voters: List[Node]) -> int:
    """Every voter voices every pending change it may voice; how many."""
    n_voiced = 0
    for m in voters:
        m.api("GET", "/v1/self/invites")
        st, pend = m.api("GET", f"/v1/chat/{room}/pending")
        for p in (pend or {}).get("pending", []) if isinstance(pend, dict) else []:
            pid = p.get("attestation_id") or p.get("row") or p.get("id")
            if pid and p.get("may_voice"):
                vs, vb = m.api("POST", f"/v1/chat/{room}/pending/{pid}/voice", {})
                ctx.step(f"{tag}:voice:{m.name}", status=vs, kind=p.get("kind") or p.get("op"), body=str(vb)[:120])
                n_voiced += 1
    return n_voiced


def admit(ctx: Ctx, tag: str, room: str, inviter: Node, invitee: Node, seated: List[Node]) -> float:
    """inviter invites invitee; invitee accepts; the seated members voice
    until every node reads the room one larger. Seconds from the invite to
    the last node reading it."""
    wait = ctx.args.arrive_wait
    t0 = time.monotonic()
    st, body = inviter.api("POST", f"/v1/communities/{room}/members", {"key_id": invitee.person})
    ctx.step(f"{tag}:invite:{invitee.name}", status=st, body=str(body)[:160])
    if st not in (200, 201, 202):
        ctx.step.fail(f"{tag}:invite_NOT:{invitee.name}", "the invitation did not leave", [inviter, invitee],
                      r"invit|binding|fetch|route|dial")
        raise MeshError(f"invite {st}: {body}")
    wait_for(f"{invitee.name} to hold the invitation", lambda: _invited(invitee, room), wait, every=0.5)
    st, body = invitee.api("POST", f"/v1/self/invites/{room}/accept", {})
    ctx.step(f"{tag}:accept:{invitee.name}", status=st, body=str(body)[:120])
    if st not in (200, 201, 202):
        raise MeshError(f"accept {invitee.name} {st}: {body}")
    want = len(seated) + 1
    deadline = time.monotonic() + wait
    while time.monotonic() < deadline:
        voice_pending(ctx, tag, room, seated)
        if all(_member_count(n, room) == want for n in seated + [invitee]):
            break
        time.sleep(1)
    else:
        ctx.step.fail(f"{tag}:seated_NOT:{invitee.name}", f"not every node reads {want} members",
                      seated + [invitee], r"room|widening|accept|proposal|binding|deliver",
                      counts={n.name: _member_count(n, room) for n in seated + [invitee]})
        raise MeshError(f"{invitee.name} never seated")
    secs = round(time.monotonic() - t0, 1)
    ctx.step(f"{tag}:seated:{invitee.name}", proves=f"every node reads the room with {want} members", secs=secs)
    return secs


def found_room(ctx: Ctx, tag: str, members: List[Node]) -> str:
    """A private room founded by members[0], every other admitted in turn."""
    a = members[0]
    st, made = a.api("POST", "/v1/communities", {"name": f"{tag} room", "private": True})
    room = (made or {}).get("community_id") if isinstance(made, dict) else None
    ctx.step(f"{tag}:found", status=st, room=room)
    if not room:
        raise MeshError(f"no room: {made}")
    seated = [a]
    for inv in members[1:]:
        admit(ctx, tag, room, a, inv, seated)
        seated.append(inv)
    return room


# ── scenarios ───────────────────────────────────────────────────────────────


def _steady(ctx: Ctx, tag: str, nodes: List[Node], room: str, shape: ms.Shape, secs: float) -> None:
    call = Call(ctx, room)
    ring_and_answer(ctx, call, nodes, shape.video, tag)
    try:
        for n in nodes:
            call.stream(n, shape)
        names = [n.name for n in nodes]
        took = call.wait_hearing(pairs_of(names), 60)
        ctx.step(f"{tag}:flowing", proves="every member hears every other", secs=took, shape=shape.describe())
        if took is None:
            ctx.step.fail(f"{tag}:flowing_NOT", "a member never heard another within 60 s", nodes,
                          r"call|leg|media|alm|unbound|link", heard=sorted(map(list, call.trace.streams())))
            raise MeshError("no media")
        time.sleep(3)
        before = counters(nodes)
        t0 = call.trace.mark("steady_start")
        stream_for(secs)
        t1 = call.trace.mark("steady_end")
        per = call.trace.window(t0, t1, among(names), call.starts())
        steady_bar(ctx, f"{tag}:steady", per, nodes, f"{secs:g} s of {'audio and video' if shape.video else 'audio'}")
        ctx.step(f"{tag}:bytes", proves="the steady window's counters (no room event: the floor the events "
                 "are read against)", delta=counters_delta(before, counters(nodes)),
                 media_payload=media_bytes(call, t0, t1), note=HANDSHAKE_NOTE)
        ctx.step(f"{tag}:senders", proves="the senders kept their schedule (skipped frames, blocked sends)",
                 members=call.member_stats(), events={n: call.trace.events_of(n) for n in names})
    finally:
        call.close()
    time.sleep(2)


def stage_stream_pair(ctx: Ctx) -> None:
    """A call of two: STEADY_SECS of two-way audio and video."""
    room = ctx.values.get("room")
    if not room:
        raise MeshError("stream_pair follows a chat stage")
    _steady(ctx, "stream_pair", _people(ctx, 2), room, ms.Shape(), STEADY_SECS)


def stage_stream3(ctx: Ctx) -> None:
    """A call of three, everyone sending audio (video is two people only)."""
    room = ctx.values.get("room3")
    if not room:
        raise MeshError("stream3 follows codes_room3")
    _steady(ctx, "stream3", _people(ctx, 3), room, ms.AUDIO_ONLY, STEADY_SECS)


def _two_streaming(ctx: Ctx, tag: str, room: str, nodes: List[Node], shape: ms.Shape) -> Call:
    call = Call(ctx, room)
    ring_and_answer(ctx, call, nodes, shape.video, tag)
    for n in nodes:
        call.stream(n, shape)
    took = call.wait_hearing(pairs_of([n.name for n in nodes]), 60)
    ctx.step(f"{tag}:flowing", proves="every caller hears every other", secs=took, shape=shape.describe())
    if took is None:
        ctx.step.fail(f"{tag}:flowing_NOT", "a caller never heard another within 60 s", nodes,
                      r"call|leg|media|alm|unbound|link")
        call.close()
        raise MeshError("no media")
    call.baseline([n for n in ctx.mesh.nodes.values() if n.proc])
    return call


def stage_stream_join(ctx: Ctx) -> None:
    """Two in a call streaming; the room's third member joins mid-stream."""
    a, b, c = _people(ctx, 3)
    room = ctx.values.get("room3")
    if not room:
        raise MeshError("stream_join follows codes_room3")
    call = _two_streaming(ctx, "stream_join", room, [a, b], ms.AUDIO_ONLY)
    try:
        stream_for(BEFORE_S + 1)
        before = call.before_event([a, b, c])
        call.trace.mark("join")
        j = call.join(c, video=False)
        same = j.get("call_id") == call.call_id
        call.stream(c, ms.AUDIO_ONLY)
        ctx.step("stream_join:joined", proves="the third member joins the live call with no ring",
                 same_call=same, opened=j.get("opened"))
        if not same:
            ctx.step.fail("stream_join:joined_NOT", "the joiner opened another call", [a, b, c], r"call: (joined|ringing)")
        stream_for(AFTER_S)
        rep = event_report(ctx, call, "stream_join", "join", [a, b, c], before, [a.name, b.name, c.name],
                           gap_of=[f"{x}<-{y}:audio" for x, y in pairs_of([a.name, b.name])])
        ff = {k: v for k, v in rep["first_frame_ms"].items() if c.name in k}
        worst = max([v for v in ff.values() if v is not None], default=None)
        ok = worst is not None and all(v is not None for v in ff.values()) and worst <= FIRST_FRAME_CEILING_MS
        ctx.step("stream_join:first_frames", proves="the joiner's first frame from each caller, and each caller's "
                 f"first frame from the joiner, ms after the join was asked (ceiling {FIRST_FRAME_CEILING_MS:g} ms)",
                 first_frame_ms=ff, worst_ms=worst, ok=ok)
        if not ok:
            ctx.step.fail("stream_join:first_frames_NOT", "the joiner and the callers did not hear each other in time",
                          [a, b, c], r"call|leg|media|alm|unbound|binding", first_frame_ms=ff)
        ctx.step("stream_join:senders", members=call.member_stats(),
                 events={n: call.trace.events_of(n) for n in call.members})
    finally:
        call.close()


def _three_streaming(ctx: Ctx, tag: str) -> Tuple[Call, Node, Node, Node, str]:
    a, b, c = _people(ctx, 3)
    room = ctx.values.get("room3")
    if not room:
        raise MeshError(f"{tag} follows codes_room3")
    call = Call(ctx, room)
    ring_and_answer(ctx, call, [a, b, c], False, tag)
    for n in (a, b, c):
        call.stream(n, ms.AUDIO_ONLY)
    took = call.wait_hearing(pairs_of([a.name, b.name, c.name]), 60)
    ctx.step(f"{tag}:flowing", proves="every member hears every other", secs=took)
    if took is None:
        ctx.step.fail(f"{tag}:flowing_NOT", "a member never heard another within 60 s", [a, b, c],
                      r"call|leg|media|alm|unbound|link")
        call.close()
        raise MeshError("no media")
    call.baseline([n for n in ctx.mesh.nodes.values() if n.proc])
    stream_for(BEFORE_S + 1)
    return call, a, b, c, room


def after_out(call: Call, who: str, mark: str) -> Dict[str, Any]:
    """What the member who went out still received, and what of theirs still
    reached the others, after `mark`."""
    t = call.trace.marks[mark]
    tr = call.trace
    out: Dict[str, Any] = {}
    with tr.lock:
        rx = [g for (r, s, m), xs in tr.got.items() if r == who for g in xs if g.t >= t]
        tx = {f"{r}<-{who}": len([g for g in xs if g.t >= t]) for (r, s, m), xs in tr.got.items() if s == who and r != who}
    out["frames_received_after"] = len(rx)
    out["last_received_after_ms"] = round((max(g.t for g in rx) - t) / 1e6, 1) if rx else None
    out["its_frames_heard_after"] = tx
    with tr.lock:
        out["epochs_received"] = sorted({g.epoch for (r, s, m), xs in tr.got.items() if r == who for g in xs})
    out["would_fail_mls_bar"] = out["frames_received_after"] > 0 or any(tx.values())
    return out


def stage_stream_leave(ctx: Ctx) -> None:
    """Three in a call; one LEAVES THE ROOM mid-stream (its socket stays open
    and it keeps sending, so what still crosses is counted)."""
    call, a, b, c, room = _three_streaming(ctx, "stream_leave")
    try:
        before = call.before_event([a, b, c])
        call.trace.mark("leave")
        st, body = c.api("POST", f"/v1/communities/{room}/leave", {})
        ctx.step("stream_leave:left", proves="the third member leaves the room while in the call", status=st,
                 body=str(body)[:160])
        if st != 200:
            ctx.step.fail("stream_leave:left_NOT", "the leave was refused", [c], r"resign|leave")
        stream_for(AFTER_S)
        event_report(ctx, call, "stream_leave", "leave", [a, b, c], before, [a.name, b.name])
        out = after_out(call, c.name, "leave")
        counts = {n.name: _member_count(n, room) for n in (a, b)}
        ctx.step("stream_leave:after", proves="the member who left: frames still received and still heard after "
                 "the leave (recorded; under MLS a member who left holds no key past the commit), and the room "
                 "as the others read it", **out, member_counts=counts, socket_ended=call.members[c.name].ended,
                 events={n: call.trace.events_of(n) for n in call.members})
    finally:
        call.close()


def stage_stream_remove(ctx: Ctx) -> None:
    """Three in a call; the third is REMOVED from the room
    (`DELETE /v1/communities/{room}/members/{key_id}`, a counted removal
    that needs the other two members' voices)."""
    call, a, b, c, room = _three_streaming(ctx, "stream_remove")
    try:
        key = _key_of(a, room, c.person)
        before = call.before_event([a, b, c])
        call.trace.mark("remove_asked")
        st, body = a.api("DELETE", f"/v1/communities/{room}/members/{key}")
        pending = st == 409 and isinstance(body, dict) and "quorum_pending" in json.dumps(body)
        ctx.step("stream_remove:asked", proves="the founder asks to remove the third member", status=st,
                 pending=pending, body=str(body)[:200])
        if st not in (200, 409):
            ctx.step.fail("stream_remove:asked_NOT", "the removal was refused", [a], r"remov|counted|quorum")
            return
        accepted = st == 200
        t0 = time.monotonic()
        while not accepted and time.monotonic() - t0 < 60:
            voice_pending(ctx, "stream_remove", room, [b])
            if _member_count(a, room) == 2 and _member_count(b, room) == 2:
                accepted = True
                break
            time.sleep(0.5)
        call.trace.mark("removal_accepted")
        ctx.step("stream_remove:accepted", proves="the removal concludes once the second member voices it, and "
                 "both remaining nodes read the room with two members", ok=accepted,
                 secs=round(time.monotonic() - t0, 1), counts={n.name: _member_count(n, room) for n in (a, b)})
        if not accepted:
            ctx.step.fail("stream_remove:accepted_NOT", "the removal never concluded", [a, b],
                          r"remov|counted|quorum|pending|voice")
        stream_for(AFTER_S)
        event_report(ctx, call, "stream_remove", "removal_accepted", [a, b, c], before, [a.name, b.name],
                     before_s=BEFORE_S)
        out = after_out(call, c.name, "removal_accepted")
        ctx.step("stream_remove:after", proves="the removed member: frames it still received after the removal "
                 "concluded, the last of them (ms after), and its own frames the others still heard. Recorded, "
                 "not judged: under MLS the bar will be zero after the commit", **out,
                 socket_ended=call.members[c.name].ended,
                 events={n: call.trace.events_of(n) for n in call.members})
    finally:
        call.close()


def stage_room2(ctx: Ctx) -> None:
    """A private room of the first two people only (the third stays out)."""
    a, b = _people(ctx, 2)
    ctx.values["room2"] = found_room(ctx, "room2", [a, b])


def stage_stream_invite(ctx: Ctx) -> None:
    """A call of two streaming while a NEW person is invited to the room and
    accepts (a membership change that does not join the call)."""
    a, b, c = _people(ctx, 3)
    room = ctx.values.get("room2")
    if not room:
        raise MeshError("stream_invite follows room2")
    call = _two_streaming(ctx, "stream_invite", room, [a, b], ms.Shape())
    try:
        stream_for(BEFORE_S + 1)
        before = call.before_event([a, b, c])
        call.trace.mark("invite")
        secs = admit(ctx, "stream_invite", room, a, c, [a, b])
        call.trace.mark("seated")
        stream_for(AFTER_S)
        event_report(ctx, call, "stream_invite", "invite", [a, b, c], before, [a.name, b.name],
                     after_s=AFTER_S + secs)
        persons_step(ctx, "stream_invite", room, [a, b, c], 30)
        ctx.step("stream_invite:seated_at", proves="seconds from the invitation to every node reading three members",
                 secs=secs, events={n: call.trace.events_of(n) for n in call.members})
    finally:
        call.close()


def add_device_lean(ctx: Ctx, owner: Node, new: Node) -> float:
    """The add-device routes only (stage_add_device's checks after the seat
    are left out): open, ask by code, the owner confirms, the new device is
    seated. Seconds from open to seated."""
    wait = min(ctx.args.arrive_wait, 90)
    t0 = time.monotonic()
    st, opened = owner.api("POST", "/v1/self/add-device", {})
    code = (opened or {}).get("code") if isinstance(opened, dict) else None
    if st != 200 or not code:
        raise MeshError(f"add-device window: {st} {str(opened)[:200]}")
    st, asked = new.api("POST", "/v1/setup/add-device", {"code": code, "label": "harness phone",
                                                         "device_class": "phone"}, token=None)
    if st != 202:
        raise MeshError(f"add-device ask: {st} {str(asked)[:200]}")

    def held() -> Optional[Dict[str, Any]]:
        st, l = owner.api("GET", "/v1/self/add-device")
        return next((r for r in (l or {}).get("requests", []) if r.get("state") == "held"), None) if st == 200 else None

    h = wait_for("the owner to hold the request", held, wait, every=0.5)
    st, conf = owner.api("POST", f"/v1/self/add-device/{h['link']}/confirm", {})
    if st != 200:
        raise MeshError(f"confirm {st}: {str(conf)[:200]}")

    def seated() -> Optional[Dict[str, Any]]:
        st, s = new.api("GET", "/v1/setup/add-device", token=None)
        if st == 200 and isinstance(s, dict) and s.get("state") in ("failed", "denied", "expired"):
            raise MeshError(f"the new device's join ended: {s}")
        return s if st == 200 and isinstance(s, dict) and s.get("state") == "seated" else None

    wait_for("the new device to be seated", seated, wait, every=0.5)
    pickup = (asked or {}).get("session_pickup") if isinstance(asked, dict) else None
    st, sess = new.api("POST", "/v1/setup/add-device/session", {"pickup": pickup}, token=None)
    tok = (sess or {}).get("access_token") if isinstance(sess, dict) else None
    if tok:
        new.token = tok
    return round(time.monotonic() - t0, 1)


def stage_stream_device(ctx: Ctx) -> None:
    """A call of two streaming while one caller adds a second device."""
    a, b = _people(ctx, 2)
    new = next((n for n in ctx.mesh.nodes.values() if not n.token and not n.canonical), None)
    room = ctx.values.get("room")
    if not room or new is None:
        raise MeshError("stream_device needs the pair room and an unclaimed node (pair-plus-device)")
    call = _two_streaming(ctx, "stream_device", room, [a, b], ms.Shape())
    try:
        stream_for(BEFORE_S + 1)
        before = call.before_event([a, b, new])
        call.trace.mark("add_device")
        try:
            secs = add_device_lean(ctx, a, new)
            ctx.step("stream_device:seated", proves="the caller's new device is seated as theirs", secs=secs)
        except MeshError as e:
            secs = 0.0
            ctx.step.fail("stream_device:seated_NOT", "the second device was not seated", [a, new],
                          r"add.device|seat|voice", error=str(e)[:300])
        call.trace.mark("device_seated")
        # The room's keys reach the new device after the seat: read whether it opens the room.
        t1 = time.monotonic()
        opened = None
        while time.monotonic() - t1 < AFTER_S:
            if new.token and new.api("GET", f"/v1/chat/{room}/messages")[0] == 200:
                opened = round(time.monotonic() - t1, 1)
                break
            time.sleep(1)
        stream_for(max(0.0, AFTER_S - (time.monotonic() - t1)))
        event_report(ctx, call, "stream_device", "add_device", [a, b, new], before, [a.name, b.name],
                     after_s=AFTER_S + secs)
        ctx.step("stream_device:room_on_device", proves="seconds after the seat until the new device opens the "
                 "pair room (None: not within the after-window)", secs=opened,
                 events={n: call.trace.events_of(n) for n in call.members})
    finally:
        call.close()


def stage_stream_restart(ctx: Ctx) -> None:
    """A call of two streaming; B's node is stopped and started; B joins the
    call again and streams. The time until media returns each way."""
    a, b = _people(ctx, 2)
    room = ctx.values.get("room")
    if not room:
        raise MeshError("stream_restart follows a chat stage")
    call = _two_streaming(ctx, "stream_restart", room, [a, b], ms.Shape())
    try:
        stream_for(BEFORE_S + 1)
        pre = call.trace.window(call.trace.mark("pre_end") - int(BEFORE_S * 1e9), call.trace.marks["pre_end"],
                                among([a.name, b.name]), call.starts())
        steady_bar(ctx, "stream_restart:before", pre, [a, b], f"the {BEFORE_S:g} s before the stop")
        call.trace.mark("stop")
        call.members[b.name].stop_ev.set()
        b.stop()
        call.members[b.name].stop()
        ctx.step("stream_restart:down", proves="B's node is stopped mid-stream")
        secs = b.start(health_timeout=ctx.args.ready_wait)
        b.login()
        call.trace.mark("up")
        before = counters([a, b])
        ctx.step("stream_restart:up", proves="B's node is back with an owner session", secs=secs,
                 a_socket_ended=call.members[a.name].ended)
        if call.members[a.name].ended:
            # A's call ended with B gone: A joins again and streams on a new socket.
            call.join(a, True)
            call.stream(a, ms.Shape(), name=f"{a.name}~2")
        t0 = time.monotonic()
        jb = None
        while time.monotonic() - t0 < 60:
            st, jb = b.api("POST", f"/v1/chat/{room}/call", {"video": True})
            if st == 200:
                break
            time.sleep(1)
        ctx.step("stream_restart:rejoin", proves="B joins the room's call again", status=st,
                 same_call=(jb or {}).get("call_id") == call.call_id if isinstance(jb, dict) else None,
                 opened=(jb or {}).get("opened") if isinstance(jb, dict) else None)
        bm = call.stream(b, ms.Shape(), name=f"{b.name}~2")
        # A restarted node holds no call: B's join OPENS a new call, and A's
        # node gives way to it (`call_replaced`), which ends A's frames
        # socket. A client opens its socket again on that; so does this.
        t_wait = time.monotonic()
        while a.name in call.members and not call.members[a.name].ended and time.monotonic() - t_wait < 15:
            time.sleep(0.2)
        a_ended = call.members[a.name].ended if a.name in call.members else None
        if a_ended and f"{a.name}~2" not in call.members:
            try:
                call.stream(a, ms.Shape(), name=f"{a.name}~2")
            except MeshError:
                call.join(a, True)
                call.stream(a, ms.Shape(), name=f"{a.name}~2")
        a_now = f"{a.name}~2" if f"{a.name}~2" in call.members else a.name
        ctx.step("stream_restart:a_socket", proves="whether A's frames socket ended when B joined again (the call "
                 "B opened replaced A's), and A's socket opened again", a_socket_ended=a_ended,
                 ended_after_up_s=round((call.members[a.name].ended_ns - call.trace.marks["up"]) / 1e9, 1)
                 if a_ended else None, reopened=a_now != a.name)
        took = call.wait_hearing([(a_now, bm.name), (bm.name, a_now)], RESTART_BACK_CEILING_S)
        stream_for(10)
        tr = call.trace
        first = {}
        for rx, tx in ((a_now, bm.name), (bm.name, a_now)):
            with tr.lock:
                xs = [g.t for g in tr.got.get((rx, tx, "audio"), [])]
            first[f"{rx}<-{tx}"] = {"from_stop_s": round((min(xs) - tr.marks["stop"]) / 1e9, 1) if xs else None,
                                    "from_up_s": round((min(xs) - tr.marks["up"]) / 1e9, 1) if xs else None}
        ok = took is not None
        ctx.step("stream_restart:back", proves=f"media returns each way after the restart (ceiling "
                 f"{RESTART_BACK_CEILING_S:g} s from the node being up)", first_audio=first, ok=ok,
                 a_rejoined=a_now != a.name)
        if not ok:
            ctx.step.fail("stream_restart:back_NOT", "media did not return both ways after the restart", [a, b],
                          r"call|leg|media|alm|unbound|binding|link", first_audio=first)
        else:
            t_back = max(min(g.t for g in tr.got[(rx, tx, "audio")]) for rx, tx in ((a_now, bm.name), (bm.name, a_now)))
            per = tr.window(t_back + int(2e9), ms.now_ns(), among([a_now, bm.name]), call.starts())
            steady_bar(ctx, "stream_restart:after", per, [a, b], "after media returned (from 2 s after)")
        ctx.step("stream_restart:bytes", delta=counters_delta(before, counters([a, b])), note=HANDSHAKE_NOTE,
                 events={n: call.trace.events_of(n) for n in call.members})
    finally:
        call.close()


AGAIN_GAPS = [3.0, 8.0, 15.0]
AGAIN_FLOW_CEILING_S = 15.0


def stage_stream_again(ctx: Ctx) -> None:
    """The same two call again soon after a call ended: a call of two
    streams audio for 10 s, both hang up, and the next call starts
    AGAIN_GAPS seconds later. Each call must carry media both ways within
    AGAIN_FLOW_CEILING_S of the answer."""
    a, b = _people(ctx, 2)
    room = ctx.values.get("room")
    if not room:
        raise MeshError("stream_again follows a chat stage")
    gaps = [None] + AGAIN_GAPS
    for i, gap in enumerate(gaps):
        if gap is not None:
            time.sleep(gap)
        call = Call(ctx, room)
        try:
            ring_and_answer(ctx, call, [a, b], False, f"stream_again{i}")
            for n in (a, b):
                call.stream(n, ms.AUDIO_ONLY)
            took = call.wait_hearing(pairs_of([a.name, b.name]), AGAIN_FLOW_CEILING_S + 15)
            if took is not None:
                stream_for(10)
            ok = took is not None and took <= AGAIN_FLOW_CEILING_S
            ctx.step(f"stream_again{i}:flowing", proves=f"a call started {gap if gap is not None else '(first)'} s "
                     f"after the last one ended carries media both ways within {AGAIN_FLOW_CEILING_S:g} s",
                     gap_s=gap, secs=took, ok=ok, events={n: call.trace.events_of(n) for n in call.members})
            if not ok:
                ctx.step.fail(f"stream_again{i}:flowing_NOT", f"the call started {gap} s after the previous one "
                              "ended carried no media", [a, b], r"call summary|alm_offer_refused|LegUp|unbound",
                              gap_s=gap, secs=took)
        finally:
            call.close()


def stage_room3of4(ctx: Ctx) -> None:
    """A private room of the first three people (the fourth stays out)."""
    a, b, c, _ = _people(ctx, 4)
    ctx.values["room3of4"] = found_room(ctx, "room3of4", [a, b, c])


def stage_stream_both(ctx: Ctx) -> None:
    """Two membership changes at the same instant from two different members
    while a call of two streams: C leaves the room as A invites D. Records
    the callers' gaps and that the room converges."""
    a, b, c, d = _people(ctx, 4)
    room = ctx.values.get("room3of4")
    if not room:
        raise MeshError("stream_both follows room3of4")
    call = _two_streaming(ctx, "stream_both", room, [a, b], ms.Shape())
    out: Dict[str, Any] = {}
    try:
        stream_for(BEFORE_S + 1)
        before = call.before_event([a, b, c, d])
        go = threading.Event()

        def leave() -> None:
            go.wait()
            out["leave"] = c.api("POST", f"/v1/communities/{room}/leave", {})

        def invite() -> None:
            go.wait()
            out["invite"] = a.api("POST", f"/v1/communities/{room}/members", {"key_id": d.person})

        ts = [threading.Thread(target=f) for f in (leave, invite)]
        for t in ts:
            t.start()
        call.trace.mark("both")
        go.set()
        for t in ts:
            t.join()
        ctx.step("stream_both:acted", proves="C's leave and A's invitation of D are sent at the same instant",
                 leave=out["leave"][0], invite=out["invite"][0], invite_body=str(out["invite"][1])[:160])
        t0 = time.monotonic()
        try:
            wait_for(f"{d.name} to hold the invitation", lambda: _invited(d, room), ctx.args.arrive_wait, every=0.5)
            st, body = d.api("POST", f"/v1/self/invites/{room}/accept", {})
            ctx.step("stream_both:accept", status=st, body=str(body)[:120])
        except MeshError:
            ctx.step.fail("stream_both:invited_NOT", "D never held the invitation", [a, d], r"invit|deliver")
        converged = None
        seen: Dict[str, Any] = {}
        c_key = _key_of(a, room, c.person)
        while time.monotonic() - t0 < ctx.args.arrive_wait:
            voice_pending(ctx, "stream_both", room, [a, b])
            seen = {n.name: sorted((_roster(n, room) or {}).keys()) for n in (a, b, d)}
            keys = {json.dumps(v) for v in seen.values()}
            if len(keys) == 1 and len(seen[a.name]) == 3 and c_key not in seen[a.name]:
                converged = round(time.monotonic() - t0, 1)
                break
            time.sleep(1)
        call.trace.mark("converged")
        ctx.step("stream_both:converged", proves="every remaining member's node lists the same three member keys: "
                 "A, B and D (C left)", secs=converged, ok=converged is not None,
                 counts={k: len(v) for k, v in seen.items()})
        if converged is None:
            ctx.step.fail("stream_both:converged_NOT", "the members' nodes do not list the same members", [a, b, c, d],
                          r"room|resign|leave|widening|accept|proposal|pending",
                          members={k: [p[-8:] for p in v] for k, v in seen.items()})
        persons_step(ctx, "stream_both", room, [a, b, d], 30)
        stream_for(max(0.0, AFTER_S - (time.monotonic() - t0)))
        event_report(ctx, call, "stream_both", "both", [a, b, c, d], before, [a.name, b.name],
                     after_s=max(AFTER_S, (converged or 0) + 5))
        ctx.step("stream_both:events", events={n: call.trace.events_of(n) for n in call.members})
    finally:
        call.close()


# ── the impairment matrix ───────────────────────────────────────────────────

MATRIX_RATES = [None, 300, 250]
MATRIX_LOSS = [(0.0, 1.0), (0.01, 1.0), (0.03, 3.0)]
MATRIX_DELAY = [0.0, 150.0]
MATRIX_SECS = float(os.environ.get("HARNESS_MATRIX_SECS", "15"))
# On 0.7.0 a call that starts within ~12 s of the room's previous call ending
# carries no media (stream_again); the matrix waits this long between calls.
CALL_SETTLE_S = float(os.environ.get("HARNESS_CALL_SETTLE_S", "16"))
# The wire's direction from alice's node toward the canonical: alice's uplink
# (harness/native/wire.py: "fwd" is dialer -> listener; a punched direct
# path is impaired by the sender's link, fwd, as well).
UPLINK = "fwd"


def contacts_all(ctx: Ctx, people: List[Node]) -> None:
    """Every pair becomes mutual contacts by a contact request through the
    canonical (the hidden people cannot dial each other's codes): x adds y
    by y's code, y accepts the request from its inbox."""
    wait = ctx.args.arrive_wait
    for n in people:
        n.node_code()
        n.api("POST", "/v1/federation/announce", {})
    for i, x in enumerate(people):
        for y in people[i + 1:]:
            st, body = y.api("GET", "/v1/self/contact-code")
            st, added = x.api("POST", "/v1/contacts", {"key_id": (body or {}).get("code")})
            if st not in (200, 201):
                ctx.step.fail(f"contacts:add_NOT:{x.name}+{y.name}", "the add by code was refused", [x],
                              r"contact|code", seen=str(added)[:300])
                raise MeshError("add refused")

            def request(y: Node = y, x: Node = x) -> Optional[Dict[str, Any]]:
                st, inv = y.api("GET", "/v1/self/invites")
                reqs = (inv or {}).get("contact_requests") if isinstance(inv, dict) else None
                return next((r for r in (reqs or []) if r.get("requester_key_id") == x.person), None)

            entry = wait_for(f"{y.name} to see {x.name}'s request", request, wait, every=1)
            acc = entry.get("accept") or {}
            st, back = y.api(acc.get("method", "POST"), acc.get("path", "/v1/contacts"), acc.get("body"))
            ctx.step(f"contacts:{x.name}+{y.name}", proves="a contact request crosses the canonical and is accepted",
                     status=st)
            if st not in (200, 201):
                raise MeshError(f"accept {st}: {back}")


def _wire_links(ctx: Ctx, name: str) -> Optional[List[Any]]:
    wires = getattr(ctx.mesh, "wires", None)
    if not isinstance(wires, dict):
        return None
    return wires.get(name)


def stage_stream_matrix(ctx: Ctx) -> None:
    """stream_pair and stream_join across uplink caps x loss x delay on the
    wired member's links: one row per cell. Each of the two calls of a cell
    starts on a link that was cleared and carried a message, so a backlog
    one call left does not land in the next. Skips while the wire layer
    (harness/native/wire.py, `mesh.wires`) is absent."""
    try:
        from .. import wire  # noqa: F401
    except ImportError:
        ctx.step.skip("stream_matrix:wire_absent", "wire layer absent: harness/native/wire.py is not in this tree")
        return
    stage_boot(ctx)
    stage_claim(ctx)
    links = _wire_links(ctx, "alice")
    if not links:
        ctx.step.skip("stream_matrix:wire_absent", "wire layer absent: mesh.wires has no links for alice "
                      "(is the topology's alice `wired: true`?)")
        return
    a, b, c = _people(ctx, 3)
    contacts_all(ctx, [a, b, c])
    room = found_room(ctx, "matrix", [a, b, c])
    rows: List[Dict[str, Any]] = []
    cells = [(r, lo, bu, de) for r in MATRIX_RATES for lo, bu in MATRIX_LOSS for de in MATRIX_DELAY]
    # HARNESS_MATRIX_CELLS=n runs the first n cells only (a smoke run).
    cells = cells[:int(os.environ.get("HARNESS_MATRIX_CELLS", len(cells)))]
    def link_ok(tag: str) -> Optional[float]:
        """With alice's links clear: a message from alice opens on bob (s),
        or None within 60 s. Says whether the cell before left the link
        backed up."""
        for lk in links:
            lk.clear()
        text = f"matrix {tag} {os.urandom(3).hex()}"
        t0 = time.monotonic()
        if a.say(room, text)[0] >= 300:
            return None
        try:
            wait_for(f"{b.name} to read alice's message", lambda: _reads(b, room, text), 60, every=0.5)
            return round(time.monotonic() - t0, 1)
        except MeshError:
            return None

    def impair() -> None:
        for lk in links:
            lk.impair(rate_kbit=rate, delay_ms=delay, loss=loss, loss_burst=burst, direction=UPLINK)

    for rate, loss, burst, delay in cells:
        cell = {"rate_kbit": rate, "loss": loss, "burst": burst, "delay_ms": delay}
        row: Dict[str, Any] = dict(cell)
        try:
            row["link_ok_s"] = link_ok("pair")
            impair()
            # stream_pair's shape: a call of two, audio and video.
            call = Call(ctx, room)
            try:
                ring_and_answer(ctx, call, [a, b], True, "matrix")
                for n in (a, b):
                    call.stream(n, ms.Shape())
                if call.wait_hearing(pairs_of([a.name, b.name]), 60) is None:
                    row["pair_flowing"] = False
                    row["pair_events"] = {n: call.trace.events_of(n) for n in call.members}
                else:
                    t0 = call.trace.mark("m0")
                    stream_for(MATRIX_SECS)
                    per = call.trace.window(t0, call.trace.mark("m1"), among([a.name, b.name]), call.starts())
                    tot = ms.Trace.total({k: v for k, v in per.items() if v.get("sent")})
                    row.update(delivery_pct=tot.get("delivery_pct"), on_time_pct=tot.get("on_time_pct"),
                               p95_ms=tot.get("p95_ms"), freezes=tot.get("freezes"))
            finally:
                call.close()
                for lk in links:
                    lk.clear()
                time.sleep(CALL_SETTLE_S)
            # stream_join's shape: two stream audio, the third joins.
            row["link_ok_join_s"] = link_ok("join")
            impair()
            call = Call(ctx, room)
            try:
                ring_and_answer(ctx, call, [a, b], False, "matrix")
                for n in (a, b):
                    call.stream(n, ms.AUDIO_ONLY)
                if call.wait_hearing(pairs_of([a.name, b.name]), 60) is None:
                    row["join_flowing"] = False
                    row["join_events"] = {n: call.trace.events_of(n) for n in call.members}
                else:
                    stream_for(8)
                    call.trace.mark("join")
                    call.join(c, video=False)
                    call.stream(c, ms.AUDIO_ONLY)
                    stream_for(12)
                    ar = call.trace.around("join", 8, 12, among([a.name, b.name, c.name]), call.starts())
                    gaps = [ar["gap_ms"].get(f"{x}<-{y}:audio") for x, y in pairs_of([a.name, b.name])]
                    row.update(gap_at_join_ms=max([g for g in gaps if g is not None], default=None),
                               joiner_first_ms={k: v for k, v in ar["first_frame_ms"].items() if c.name in k})
            finally:
                call.close()
        except MeshError as e:
            row["error"] = str(e)[:200]
        finally:
            for lk in links:
                lk.clear()
            time.sleep(CALL_SETTLE_S)
        rows.append(row)
        ctx.step("stream_matrix:cell", proves="one cell, alice's links impaired toward the peer: a call "
                 f"of two streams audio and video for {MATRIX_SECS:g} s (delivery, on-time, p95, freezes); "
                 "then two stream audio and the room's third member joins (gap at the join, the "
                 "joiner's first frames). Before each call alice's link is cleared, a message must cross "
                 f"(link_ok_*: seconds, None = not in 60 s), it rests {CALL_SETTLE_S:g} s, and is impaired again",
                 **row)
    ctx.values["matrix"] = rows
    head = "rate_kbit loss burst delay_ms (clear link: message s before each call) | delivery% on_time% p95_ms freezes | gap_at_join_ms joiner_first_ms(max)"
    lines = [head]
    for r in rows:
        ff = [v for v in (r.get("joiner_first_ms") or {}).values() if v is not None]
        lines.append(f"{r['rate_kbit'] or '-'} {r['loss']:g} {r['burst']:g} {r['delay_ms']:g} "
                     f"(link {r.get('link_ok_s')}/{r.get('link_ok_join_s')} s) | "
                     f"{r.get('delivery_pct')} {r.get('on_time_pct')} {r.get('p95_ms')} {r.get('freezes')} | "
                     f"{r.get('gap_at_join_ms')} {max(ff) if ff else None}{'  ' + r['error'] if r.get('error') else ''}")
    print("\n".join(lines), flush=True)
    ctx.step("stream_matrix:table", proves="one row per cell (alice's uplink impaired)", rows=lines)


# ── registration ────────────────────────────────────────────────────────────

try:
    import importlib.util as _ilu
    _HAS_WIRE = _ilu.find_spec(f"{__package__.rsplit('.', 1)[0]}.wire") is not None
except (ImportError, ValueError):
    _HAS_WIRE = False

TOPOLOGIES = {
    "quad-codes-only": {"nodes": [{"id": "alice"}, {"id": "bob"}, {"id": "carol"}, {"id": "dave"}]},
    # The matrix: alice's links run through the wire layer (harness/native/wire.py).
    # Every node hidden and wired (wire.py: full interposition), so every
    # byte of alice's crosses her wire to the canonical, the one impaired.
    "wired-trio-hidden": {"nodes": [
        {"id": "canonical", "canonical": True, "claim": True, "hidden": True, "wired": True},
        {"id": "alice", "hidden": True, "wired": True},
        {"id": "bob", "hidden": True, "wired": True},
        {"id": "carol", "hidden": True, "wired": True},
    ]},
}

STAGES = {
    "stream_pair": stage_stream_pair, "stream3": stage_stream3, "stream_join": stage_stream_join,
    "stream_leave": stage_stream_leave, "stream_remove": stage_stream_remove, "room2": stage_room2,
    "stream_invite": stage_stream_invite, "stream_device": stage_stream_device,
    "stream_restart": stage_stream_restart, "room3of4": stage_room3of4, "stream_both": stage_stream_both,
    "stream_matrix": stage_stream_matrix, "stream_again": stage_stream_again,
}

_PAIR = ["boot", "claim", "codes", "codes_chat"]
_TRIO = ["boot", "claim", "codes", "codes_room3"]

SCENARIOS = {
    "stream_pair": ("pair-codes-only", _PAIR + ["stream_pair"]),
    "stream3": ("trio-codes-only", _TRIO + ["stream3"]),
    "stream_join": ("trio-codes-only", _TRIO + ["stream_join"]),
    "stream_leave": ("trio-codes-only", _TRIO + ["stream_leave"]),
    "stream_remove": ("trio-codes-only", _TRIO + ["stream_remove"]),
    "stream_invite": ("trio-codes-only", ["boot", "claim", "codes", "room2", "stream_invite"]),
    "stream_device": ("pair-plus-device", _PAIR + ["stream_device"]),
    "stream_restart": ("pair-codes-only", _PAIR + ["stream_restart"]),
    "stream_again": ("pair-codes-only", _PAIR + ["stream_again"]),
    "stream_both": ("quad-codes-only", ["boot", "claim", "codes", "room3of4", "stream_both"]),
    # Boots its own mesh inside the stage, so it skips before booting anything
    # while the wire layer is absent.
    "stream_matrix": ("wired-trio-hidden" if _HAS_WIRE else "trio-codes-only", ["stream_matrix"]),
}

PLANS = {
    "stream_pair": f"a call of two streams audio (50/s x 160 B) and video (30/s x 600 B, 6 KB keyframe every 2 s) "
                   f"both ways for {STEADY_SECS:g} s: delivery and on-time >= 99 %, no freeze",
    "stream3": f"a call of three, everyone streaming audio for {STEADY_SECS:g} s: the same bar",
    "stream_join": "two stream; the room's third member joins the call mid-stream: the callers' gap, the joiner's "
                   "first frames",
    "stream_leave": "three stream; one leaves the room mid-stream: the gap for the two who remain, and what the "
                    "leaver still receives",
    "stream_remove": "three stream; one is removed (counted removal, the second member voices it): the gap, and "
                     "frames the removed member still receives",
    "room2": "a private room of two (the third person stays out)",
    "stream_invite": "two stream while a third person is invited and accepts: the callers' gap",
    "stream_device": "two stream while one adds a second device: the callers' gap",
    "stream_restart": "two stream; B's node stops and starts and B joins again: time until media returns each way",
    "stream_again": "a call of two, both hang up, the next call starts 3, 8 and 15 s later: media within 15 s each time",
    "room3of4": "a private room of three (the fourth person stays out)",
    "stream_both": "two stream while C leaves and A invites D at the same instant: gaps, and the room converges",
    "stream_matrix": "stream_pair/stream_join across uplink caps x loss x delay (skips without the wire layer)",
}
