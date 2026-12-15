"""Two people in two calls of one room (the call split, field 2026-12-14).

In a room of two both people were in call X (A opened it, B joined it). A's
client sent a leave while B was still in X; nine seconds later A pressed
call again. A's node had marked X over when it left, so it opened a new
call Y and rang B. B's node, in X, dropped the ring (it had not opened X),
and A's ring ended as "answered" because a media leg to B's node came up.
Two calls, no media between them, and the leg between the nodes dropping
and reopening every 16 s.

The stages here press call the way the field did and read, on every node,
which call id it is in (`GET /v1/chat/{room}/call` → `joined.call_id`):

- `call_rejoin`: A opens and rings, B answers; A leaves and presses call
  again 9 s later. Both must report the same call id within 15 s, A's
  second join must answer `opened: false` with B's call id, a frame must
  cross each way, and for 40 s neither call socket may carry a `leg_down`.
- `call_rejoin_joined`: the field's shape: B presses call itself and joins
  A's call without hearing its ring; then A leaves and rejoins.
- `call_rejoin_other`: the member who did not open the call leaves and
  rejoins.
- `call_rejoin3`: a room of three, all in the call; the opener leaves and
  rejoins. Then a call of two, and the third member (rung, never in it)
  presses call: it must land in the other two's call.
- `call_split_ring`: a room of three; A rings, B answers, C declines; then C
  presses call while A and B are in the call. C must land in their call.
- `call_split_decline`: a room of two; A rings, B declines, A stays in its
  call; B presses call. One call id on both.
- `call_mix_second`: restart the second person's node on the binary named
  by CIRIS_HARNESS_MIX_BINARY (the mixed-binary check: one node on each
  build), then the plain call and the rejoin run across the two builds.
"""
from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ..mesh import MeshError, Node, WebSocket, wait_for
from ..scenarios import Ctx, _linked_to, _people, _ringing

REJOIN_AFTER_S = 9.0
SAME_CALL_WITHIN_S = 15.0
LEG_HOLD_S = 40.0


def _joined(n: Node, room: str) -> Dict[str, Any]:
    st, body = n.api("GET", f"/v1/chat/{room}/call")
    return ((body or {}).get("joined") or {}) if st == 200 and isinstance(body, dict) else {}


def _cid(n: Node, room: str) -> Optional[str]:
    return _joined(n, room).get("call_id")


def _short(cid: Optional[str]) -> Optional[str]:
    return cid[:12] if cid else None


def _ids(nodes: List[Node], room: str) -> Dict[str, Optional[str]]:
    return {n.name: _short(_cid(n, room)) for n in nodes}


# Video is for a call of two (`video_two_people_only`); a stage with three
# members sets this False and its frames are audio.
VIDEO = {"on": True}


def _press(n: Node, room: str, alert: Optional[str] = "ring") -> Tuple[int, Dict[str, Any]]:
    body: Dict[str, Any] = {"video": VIDEO["on"]}
    if alert:
        body["alert"] = alert
    st, j = n.api("POST", f"/v1/chat/{room}/call", body)
    return st, (j if isinstance(j, dict) else {})


def _join(ctx: Ctx, n: Node, room: str, alert: Optional[str] = "ring") -> Tuple[int, Dict[str, Any]]:
    """What a client does to press call: POST the join, then open the call's
    frames socket and hold it open."""
    st, j = _press(n, room, alert)
    if st == 200:
        _drop_sock(ctx, n)
        _sock(ctx, n, room)
    return st, j


def _leave(n: Node, room: str) -> Tuple[int, Any]:
    return n.api("DELETE", f"/v1/chat/{room}/call?left=left")


def _hang_up(ctx: Ctx, n: Node, room: str) -> Tuple[int, Any]:
    """What a client does to leave: DELETE the call, then close its socket."""
    out = _leave(n, room)
    _drop_sock(ctx, n)
    return out


def _leg_downs(n: Node) -> int:
    return len(n.grep(r"LegDown"))


def _ring_ends(n: Node) -> List[str]:
    return [line[line.index("call: ringing over"):][:160] if "call: ringing over" in line else line[-200:]
            for line in n.grep(r"ringing over")]


def _same_call(ctx: Ctx, tag: str, nodes: List[Node], room: str, within: float) -> Optional[str]:
    """Every node reports one call id within `within` seconds."""
    t0 = time.monotonic()

    def one() -> Optional[str]:
        ids = [_cid(n, room) for n in nodes]
        return ids[0] if ids[0] and all(i == ids[0] for i in ids) else None

    try:
        cid = wait_for("every node in one call", one, within, every=0.5)
        ctx.step(f"{tag}:same_call", proves="every member's node reports the same call id",
                 secs=round(time.monotonic() - t0, 1), call_id=_short(cid))
        return cid
    except MeshError:
        ctx.step.fail(f"{tag}:same_call_NOT", f"the members are in different calls of one room after {within:.0f} s",
                      nodes, r"call: (joined|joining|left|ringing|both)|ringing over|gives way|live call",
                      call_ids=_ids(nodes, room),
                      attendees={n.name: len(_joined(n, room).get("attendees") or []) for n in nodes},
                      legs={n.name: _joined(n, room).get("legs") for n in nodes},
                      ring_ends={n.name: _ring_ends(n)[-2:] for n in nodes})
        return None


class Sock:
    """A node's call frames socket held open as a client holds it for the
    whole call (closing it leaves the call), with a reader thread that
    records frames by sender tag and the socket's JSON events."""

    def __init__(self, n: Node, room: str) -> None:
        self.n, self.room = n, room
        self.ws = WebSocket(n.url, f"/v1/chat/{room}/call/frames", n.token)
        self.tag = b"hx-" + n.name.encode() + b"-" + os.urandom(6).hex().encode()
        self.heard: Dict[bytes, int] = {}
        self.events: List[Dict[str, Any]] = []
        self.alive = True
        self.t0 = time.monotonic()
        self.stop = threading.Event()
        self.th = threading.Thread(target=self._pump, daemon=True)
        self.th.start()

    def _pump(self) -> None:
        while not self.stop.is_set():
            try:
                r = self.ws.recv(timeout=1)
            except Exception:  # noqa: BLE001
                self.alive = False
                return
            if not r:
                continue
            if r[0] == 0x2:
                i = r[1].find(b"hx-")
                if i >= 0:
                    key = b"-".join(r[1][i:i + 80].split(b"-")[:3])
                    self.heard[key] = self.heard.get(key, 0) + 1
            else:
                try:
                    ev = json.loads(r[1])
                except Exception:  # noqa: BLE001
                    continue
                if isinstance(ev, dict):
                    ev["_t"] = round(time.monotonic() - self.t0, 1)
                    self.events.append(ev)

    def frames_from(self, other: "Sock") -> int:
        return self.heard.get(other.tag, 0)

    def send(self) -> None:
        try:
            # call_frames VERSION 1, codec 0x01 (video) or 0xFF (opaque: audio), base layer.
            codec = 0x01 if VIDEO["on"] else 0xFF
            self.ws.send(0x2, bytes([1, codec, 0, 0, 0]) + self.tag + b"-" + os.urandom(400 if VIDEO["on"] else 64))
        except Exception:  # noqa: BLE001
            self.alive = False

    def close(self) -> None:
        self.stop.set()
        try:
            self.ws.close()
        except Exception:  # noqa: BLE001
            pass
        self.th.join(timeout=3)


def _socks(ctx: Ctx) -> Dict[str, Sock]:
    return ctx.values.setdefault("call_socks", {})


def _sock(ctx: Ctx, n: Node, room: str) -> Optional[Sock]:
    """The node's open call socket, opened now if it has none (or it died)."""
    s = _socks(ctx).get(n.name)
    if s and s.alive and s.room == room:
        return s
    if s:
        s.close()
    try:
        s = Sock(n, room)
    except Exception as e:  # noqa: BLE001
        ctx.step(f"socket:{n.name}", opened=False, error=str(e)[:200])
        _socks(ctx).pop(n.name, None)
        return None
    _socks(ctx)[n.name] = s
    return s


def _drop_sock(ctx: Ctx, n: Node) -> None:
    s = _socks(ctx).pop(n.name, None)
    if s:
        s.close()


def _talk(ctx: Ctx, tag: str, nodes: List[Node], room: str, hold: float = 0.0) -> bool:
    """A video frame from every member opens on every other member's call
    socket; then, for `hold` seconds, frames keep flowing and the sockets'
    events are counted (a `leg_down` on any socket fails the step)."""
    wait = min(ctx.args.arrive_wait, 60)
    socks = {n.name: _sock(ctx, n, room) for n in nodes}
    if not all(socks.values()):
        ctx.step.fail(f"{tag}:socket_NOT", "a call frames socket did not open", nodes, r"call|socket",
                      call_ids=_ids(nodes, room))
        return False
    base = {k: {o: socks[k].frames_from(socks[o]) for o in socks if o != k} for k in socks}

    def got() -> Dict[str, Dict[str, int]]:
        return {k: {o: socks[k].frames_from(socks[o]) - base[k][o] for o in socks if o != k} for k in socks}

    t0 = time.monotonic()
    deadline = t0 + wait
    while time.monotonic() < deadline and not all(c > 0 for v in got().values() for c in v.values()):
        for s in socks.values():
            s.send()
        time.sleep(0.2)
    g = got()
    ok = all(c > 0 for v in g.values() for c in v.values())
    ctx.step(f"{tag}:heard", proves="a frame from every member opens on every other member's call socket",
             ok=ok, secs=round(time.monotonic() - t0, 1), frames=g, call_ids=_ids(nodes, room))
    if not ok:
        ctx.step.fail(f"{tag}:heard_NOT", "a member's frames never reached another member", nodes,
                      r"call|frame|stream|leg|media", frames=g, call_ids=_ids(nodes, room),
                      events={k: [e.get("type") for e in s.events][-12:] for k, s in socks.items()})
    if hold > 0 and ok:
        logs0 = {n.name: _leg_downs(n) for n in nodes}
        marks = {k: time.monotonic() - s.t0 for k, s in socks.items()}
        base = {k: {o: socks[k].frames_from(socks[o]) for o in socks if o != k} for k in socks}
        end = time.monotonic() + hold
        while time.monotonic() < end:
            for s in socks.values():
                s.send()
            time.sleep(0.5)
        downs = {k: [e for e in s.events if e.get("type") == "leg_down" and e["_t"] >= marks[k]]
                 for k, s in socks.items()}
        ups = {k: len([e for e in s.events if e.get("type") == "leg_up" and e["_t"] >= marks[k]])
               for k, s in socks.items()}
        logs = {n.name: _leg_downs(n) - logs0[n.name] for n in nodes}
        flowed = got()
        quiet = not any(downs.values()) and not any(logs.values())
        still = all(c > 0 for v in flowed.values() for c in v.values())
        ctx.step(f"{tag}:legs_held", proves=f"for {hold:.0f} s no leg goes down on any member's node and frames "
                 "keep arriving", leg_down_events={k: len(v) for k, v in downs.items()}, leg_up_events=ups,
                 leg_down_log_lines=logs, frames_during_hold=flowed, call_ids=_ids(nodes, room))
        if not quiet:
            ctx.step.fail(f"{tag}:legs_held_NOT", "a leg between the members dropped while they were in the call",
                          nodes, r"LegDown|LegUp|call reach",
                          downs={k: [(e.get("_t"), e.get("cause"), e.get("up_for_ms")) for e in v][:8]
                                 for k, v in downs.items()}, log_lines=logs)
        if not still:
            ctx.step.fail(f"{tag}:frames_held_NOT", "frames stopped arriving during the hold", nodes,
                          r"call|frame|leg", frames=flowed)
    return ok


def _ring_answer(ctx: Ctx, tag: str, opener: Node, others: List[Node], room: str) -> Optional[str]:
    """The opener rings; each other member hears the ring and answers."""
    wait = min(ctx.args.arrive_wait, 60)
    st, j = _join(ctx, opener, room)
    cid = j.get("call_id")
    ctx.step(f"{tag}:open", proves=f"{opener.name} opens a call that rings the room", status=st,
             call_id=_short(cid), opened=j.get("opened"))
    if st != 200 or not cid:
        ctx.step.fail(f"{tag}:open_NOT", "the call did not open", [opener], r"call", body=str(j)[:300])
        raise MeshError("no call")
    for n in others:
        try:
            wait_for(f"{n.name} to hear the ring", lambda n=n: _ringing(n, room), wait, every=0.5)
        except MeshError:
            ctx.step.fail(f"{tag}:ring_NOT:{n.name}", "the ring never arrived", [opener, n], r"ring|call")
        st, jb = _join(ctx, n, room, alert=None)
        same = st == 200 and jb.get("call_id") == cid
        ctx.step(f"{tag}:answer:{n.name}", proves="the answer lands in the ringing call", status=st, same_call=same,
                 opened=jb.get("opened"))
        if not same:
            ctx.step.fail(f"{tag}:answer_NOT:{n.name}", "the answer did not join the ringing call", [opener, n],
                          r"call|join", got=_short(jb.get("call_id")), want=_short(cid))
    return cid


def _rejoin(ctx: Ctx, tag: str, leaver: Node, stayers: List[Node], room: str, cid: str) -> None:
    """`leaver` leaves the call the others stay in, presses call again
    REJOIN_AFTER_S later, and must land back in it."""
    nodes = [leaver] + stayers
    st, out = _hang_up(ctx, leaver, room)
    ctx.step(f"{tag}:left", proves=f"{leaver.name} leaves while {[n.name for n in stayers]} stay in the call",
             status=st, left=(out or {}).get("left") if isinstance(out, dict) else None,
             stayers_in=_ids(stayers, room))
    time.sleep(REJOIN_AFTER_S)
    stay_ids = _ids(stayers, room)
    st, j = _join(ctx, leaver, room)
    got = j.get("call_id")
    ctx.step(f"{tag}:pressed_again", proves=f"{leaver.name} presses call {REJOIN_AFTER_S:.0f} s after leaving",
             status=st, call_id=_short(got), opened=j.get("opened"), stayers_in=stay_ids)
    # The join's answer has no `opened` field; the node logs it ("call joined
    # ... opened=false"), read here.
    opened_log = [ln[ln.index("opened="):][:12] for ln in leaver.grep(r"ciris_field: call joined")[-1:]]
    if st != 200 or got != cid or opened_log != ["opened=false"]:
        ctx.step.fail(f"{tag}:rejoined_NOT", "pressing call again did not join (opened=false) the call the "
                      "others are still in", nodes, r"call: (joined|joining|left)|opened|live call",
                      got=_short(got), opened=opened_log, live=_short(cid), stayers_in=stay_ids)
    else:
        ctx.step(f"{tag}:rejoined", proves="the join answered the others' call id, joined with opened=false",
                 opened=opened_log)
    if _same_call(ctx, tag, nodes, room, SAME_CALL_WITHIN_S):
        _talk(ctx, tag, nodes, room, hold=LEG_HOLD_S)
    else:
        # Still measured: do frames cross between two calls of one room?
        _talk(ctx, f"{tag}:split", nodes, room, hold=0)
        time.sleep(20)
        ctx.step(f"{tag}:after_20s", call_ids=_ids(nodes, room),
                 legs={n.name: _joined(n, room).get("legs") for n in nodes},
                 leg_down_log_lines={n.name: _leg_downs(n) for n in nodes},
                 ring_ends={n.name: _ring_ends(n)[-2:] for n in nodes})


def _all_leave(ctx: Ctx, nodes: List[Node], room: str) -> None:
    for n in nodes:
        _hang_up(ctx, n, room)
    time.sleep(3)


def stage_call_rejoin(ctx: Ctx) -> None:
    a, b = _people(ctx, 2)
    room = ctx.values["room"]
    cid = _ring_answer(ctx, "rejoin", a, [b], room)
    if not cid or not _same_call(ctx, "rejoin:first", [a, b], room, 30):
        raise MeshError("the first call never formed")
    _talk(ctx, "rejoin:first", [a, b], room)
    _rejoin(ctx, "rejoin", a, [b], room, cid)
    _all_leave(ctx, [a, b], room)


def stage_call_rejoin_other(ctx: Ctx) -> None:
    a, b = _people(ctx, 2)
    room = ctx.values["room"]
    cid = _ring_answer(ctx, "rejoin_other", a, [b], room)
    if not cid or not _same_call(ctx, "rejoin_other:first", [a, b], room, 30):
        raise MeshError("the first call never formed")
    _talk(ctx, "rejoin_other:first", [a, b], room)
    _rejoin(ctx, "rejoin_other", b, [a], room, cid)
    _all_leave(ctx, [a, b], room)


def stage_call_rejoin_joined(ctx: Ctx) -> None:
    """A opens with a ring; B presses call before the ring reaches it and
    joins A's call through the room's call row (no ring heard)."""
    a, b = _people(ctx, 2)
    room = ctx.values["room"]
    shape = "ring"
    st, j = _join(ctx, a, room)
    cid = j.get("call_id")
    ctx.step("rejoin_joined:open", proves="A opens a call that rings the room", status=st, call_id=_short(cid))
    if st != 200 or not cid:
        raise MeshError("no call")

    def row_seen() -> Optional[str]:
        if _ringing(b, room):
            return "ring"
        st2, body = b.api("GET", f"/v1/chat/{room}/call")
        calls = (body or {}).get("calls") if isinstance(body, dict) else None
        return "row" if calls else None

    seen = wait_for("B to see A's call row", row_seen, 30, every=0.1)
    if seen == "ring":
        # The ring beat the row here: press with the ring heard would be an
        # answer. Open the call without a ring instead (the row is the only
        # way B learns of it).
        shape = "open"
        _hang_up(ctx, a, room)
        time.sleep(3)
        st, j = _join(ctx, a, room, alert="open")
        cid = j.get("call_id")
        wait_for("B to see A's call row", lambda: (lambda bd: True if (bd or {}).get("calls") and any(
            c.get("call_id") == cid for c in bd["calls"]) else None)(b.api("GET", f"/v1/chat/{room}/call")[1]),
            30, every=0.2)
    st, jb = _join(ctx, b, room, alert=None)
    ctx.step("rejoin_joined:b_pressed", proves="B presses call with no ring heard and joins A's call through the "
             "room's call row", shape=shape, status=st, same_call=jb.get("call_id") == cid, opened=jb.get("opened"),
             b_was_ringing=bool(_ringing(b, room)))
    if jb.get("call_id") != cid:
        ctx.step.fail("rejoin_joined:b_pressed_NOT", "B's press did not land in A's call", [a, b], r"call")
    if not _same_call(ctx, "rejoin_joined:first", [a, b], room, 30):
        raise MeshError("the first call never formed")
    _talk(ctx, "rejoin_joined:first", [a, b], room)
    _rejoin(ctx, "rejoin_joined", a, [b], room, cid)
    _all_leave(ctx, [a, b], room)


def stage_call_rejoin3(ctx: Ctx) -> None:
    room = ctx.values.get("room3")
    if not room:
        raise MeshError("call_rejoin3 follows codes_room3")
    a, b, c = _people(ctx, 3)
    VIDEO["on"] = False
    cid = _ring_answer(ctx, "rejoin3", a, [b, c], room)
    if not cid or not _same_call(ctx, "rejoin3:first", [a, b, c], room, 30):
        raise MeshError("the first call never formed")
    _talk(ctx, "rejoin3:first", [a, b, c], room)
    _rejoin(ctx, "rejoin3", a, [b, c], room, cid)
    _all_leave(ctx, [a, b, c], room)
    time.sleep(3)
    # A call of two in the room of three; the third was rung and never joined.
    cid2 = _ring_answer(ctx, "rejoin3_late", a, [b], room)
    try:
        wait_for("C's ring to end (B answered)", lambda: None if _ringing(c, room) else True, 70, every=1)
    except MeshError:
        pass
    if not cid2 or not _same_call(ctx, "rejoin3_late:pair", [a, b], room, 30):
        raise MeshError("the call of two never formed")
    st, j = _join(ctx, c, room)
    ctx.step("rejoin3_late:c_pressed", proves="the member who was never in the call presses call and lands in "
             "the other two's", status=st, same_call=j.get("call_id") == cid2, opened=j.get("opened"))
    if _same_call(ctx, "rejoin3_late", [a, b, c], room, SAME_CALL_WITHIN_S):
        _talk(ctx, "rejoin3_late", [a, b, c], room, hold=20)
    _all_leave(ctx, [a, b, c], room)


def stage_call_split_ring(ctx: Ctx) -> None:
    """Room of three: A rings, B answers, C declines; C then presses call while
    A and B are in the call (C's node marked it over when it declined)."""
    room = ctx.values.get("room3")
    if not room:
        raise MeshError("call_split_ring follows codes_room3")
    a, b, c = _people(ctx, 3)
    VIDEO["on"] = False
    wait = min(ctx.args.arrive_wait, 60)
    st, j = _join(ctx, a, room)
    cid = j.get("call_id")
    ctx.step("split_ring:open", status=st, call_id=_short(cid))
    for n in (b, c):
        wait_for(f"{n.name} to hear the ring", lambda n=n: _ringing(n, room), wait, every=0.5)
    st, said = c.api("POST", f"/v1/chat/{room}/call/decline", {"reason": "declined"})
    ctx.step("split_ring:c_declined", status=st, declined=(said or {}).get("declined") if isinstance(said, dict) else None)
    st, jb = _join(ctx, b, room, alert=None)
    ctx.step("split_ring:b_answered", status=st, same_call=jb.get("call_id") == cid)
    if not _same_call(ctx, "split_ring:pair", [a, b], room, 30):
        raise MeshError("the call of two never formed")
    _talk(ctx, "split_ring:pair", [a, b], room)
    time.sleep(5)
    st, jc = _join(ctx, c, room)
    ctx.step("split_ring:c_pressed", proves="C, who declined, presses call while A and B are in the call",
             status=st, call_id=_short(jc.get("call_id")), same_call=jc.get("call_id") == cid, opened=jc.get("opened"))
    if _same_call(ctx, "split_ring", [a, b, c], room, SAME_CALL_WITHIN_S + 15):
        _talk(ctx, "split_ring", [a, b, c], room, hold=20)
    else:
        _talk(ctx, "split_ring:split", [a, b, c], room, hold=0)
    _all_leave(ctx, [a, b, c], room)


def stage_call_split_decline(ctx: Ctx) -> None:
    """Room of two: A rings, B declines, A stays in its call; B presses call."""
    a, b = _people(ctx, 2)
    room = ctx.values["room"]
    wait = min(ctx.args.arrive_wait, 60)
    st, j = _join(ctx, a, room)
    cid = j.get("call_id")
    wait_for(f"{b.name} to hear the ring", lambda: _ringing(b, room), wait, every=0.5)
    st, _ = b.api("POST", f"/v1/chat/{room}/call/decline", {"reason": "declined"})
    ctx.step("split_decline:b_declined", status=st, call_id=_short(cid))
    time.sleep(5)
    a_in = _cid(a, room)
    st, jb = _join(ctx, b, room)
    ctx.step("split_decline:b_pressed", proves="B, who declined, presses call while A is still in its call",
             status=st, a_in=_short(a_in), b_call=_short(jb.get("call_id")), opened=jb.get("opened"))
    if not a_in:
        ctx.step.fail("split_decline:a_stayed_NOT", "A was not in its call when B pressed (the scenario's premise)",
                      [a], r"call: (left|ringing)")
    if _same_call(ctx, "split_decline", [a, b], room, SAME_CALL_WITHIN_S + 15):
        _talk(ctx, "split_decline", [a, b], room, hold=20)
    else:
        _talk(ctx, "split_decline:split", [a, b], room, hold=0)
    _all_leave(ctx, [a, b], room)


def stage_call_mix_second(ctx: Ctx) -> None:
    """Restart the second person's node on CIRIS_HARNESS_MIX_BINARY, on the
    same home: one node runs each build."""
    path = os.environ.get("CIRIS_HARNESS_MIX_BINARY")
    if not path or not Path(path).exists():
        raise MeshError("call_mix_second needs CIRIS_HARNESS_MIX_BINARY naming the other build")
    a, b = _people(ctx, 2)
    before = b.identity()
    b.stop()
    b.binary = Path(path)
    b.start(health_timeout=ctx.args.ready_wait)
    b.login()
    same = b.identity() == before
    ctx.step("mix:restarted", proves=f"{b.name} runs the other build on the same home and identity",
             a_binary=str(a.binary), b_binary=str(b.binary), same_identity=same)
    if not same:
        ctx.step.fail("mix:identity_NOT", "the node came back on a different identity", [b], r"identity|key")
    wait_for("the two nodes to be linked again", lambda: _linked_to(a, b) and _linked_to(b, a) or None,
             min(ctx.args.arrive_wait, 90), every=1)
    time.sleep(8)


def stage_call_ring_no_route(ctx: Ctx) -> None:
    """A rings while B's one link to the mesh is cut; the link returns about
    8 s later, while the ring lasts. B must hear the ring and answer it, and
    A's ring must end "answered" (field 2026-12-14: the ring's envelope
    found no route, the ring ended "cancelled" 7 s in, and the callee never
    heard it)."""
    a, b = _people(ctx, 2)
    room = ctx.values["room"]
    proxies = ctx.mesh.proxies.get(b.name) or []
    if not proxies:
        raise MeshError(f"{b.name} has no droppable link (use pair-hidden-droppable)")
    hold = 8.0
    cut = sum(px.drop(hold) for px in proxies)
    t0 = time.monotonic()
    st, j = _join(ctx, a, room)
    cid = j.get("call_id")
    ctx.step("ring_no_route:rang", proves="A rings while B's link is cut", status=st, call_id=_short(cid),
             connections_cut=cut, hold_s=hold)
    try:
        wait_for(f"{b.name} to hear the ring", lambda: _ringing(b, room), 44, every=0.5)
        heard = round(time.monotonic() - t0, 1)
        ctx.step("ring_no_route:heard", proves="B hears the ring after its link returns", secs=heard)
    except MeshError:
        ctx.step.fail("ring_no_route:heard_NOT", "B never heard the ring after its link returned", [a, b],
                      r"ring|envelope outcome|ringing over|sent again",
                      ring_ends=_ring_ends(a)[-2:], outcomes=[l[-160:] for l in a.grep(r"sealed envelope outcome")[-4:]])
        return
    st, jb = _join(ctx, b, room, alert=None)
    ctx.step("ring_no_route:answered", status=st, same_call=jb.get("call_id") == cid)
    if jb.get("call_id") != cid:
        ctx.step.fail("ring_no_route:answer_NOT", "B's answer did not land in A's call", [a, b], r"call")
    try:
        wait_for("A's ring to end", lambda: _ring_ends(a) or None, 20, every=0.5)
    except MeshError:
        pass
    ends = _ring_ends(a)
    ok = bool(ends) and 'why="answered"' in ends[-1]
    ctx.step("ring_no_route:ring_end", proves="A's ring ended answered", end=ends[-1:] if ends else None)
    if not ok:
        ctx.step.fail("ring_no_route:ring_end_NOT", "A's ring did not end answered", [a], r"ringing over", ends=ends[-2:])
    if _same_call(ctx, "ring_no_route", [a, b], room, 15):
        _talk(ctx, "ring_no_route", [a, b], room)
    _all_leave(ctx, [a, b], room)


STAGES = {
    "call_ring_no_route": stage_call_ring_no_route,
    "call_rejoin": stage_call_rejoin,
    "call_rejoin_other": stage_call_rejoin_other,
    "call_rejoin_joined": stage_call_rejoin_joined,
    "call_rejoin3": stage_call_rejoin3,
    "call_split_ring": stage_call_split_ring,
    "call_split_decline": stage_call_split_decline,
    "call_mix_second": stage_call_mix_second,
}

_PAIR = ["boot", "claim", "codes", "codes_chat"]
_TRIO = ["boot", "claim", "codes", "codes_room3"]

SCENARIOS = {
    "call_ring_no_route": ("pair-hidden-droppable", ["boot", "claim", "contact_request", "codes_chat",
                                                     "call_ring_no_route"]),
    "call_rejoin": ("pair-codes-only", _PAIR + ["call_rejoin"]),
    "call_rejoin_joined": ("pair-codes-only", _PAIR + ["call_rejoin_joined"]),
    "call_rejoin_other": ("pair-codes-only", _PAIR + ["call_rejoin_other"]),
    "call_rejoin3": ("trio-codes-only", _TRIO + ["call_rejoin3"]),
    "call_split_ring": ("trio-codes-only", _TRIO + ["call_split_ring"]),
    "call_split_decline": ("pair-codes-only", _PAIR + ["call_split_decline"]),
    "call_mixed": ("pair-codes-only", _PAIR + ["call_mix_second", "call", "call_rejoin", "call_rejoin_other",
                                               "call_split_decline"]),
}

PLANS = {
    "call_ring_no_route": "A rings while B's link is cut for 8 s: B hears the ring once its link returns, answers, "
                          "and A's ring ends answered",
    "call_rejoin": "A opens and rings, B answers; A leaves and presses call 9 s later: one call id on both within "
                   "15 s, A's join opened=false with B's id, frames both ways, no leg_down for 40 s",
    "call_rejoin_joined": "B presses call with no ring heard and joins A's call; then A leaves and rejoins",
    "call_rejoin_other": "A opens, B answers; B (not the opener) leaves and presses call 9 s later",
    "call_rejoin3": "room of three all in the call; the opener leaves and rejoins; then the third member, never "
                    "in a call of the other two, presses call and lands in it",
    "call_split_ring": "room of three: A rings, B answers, C declines, then C presses call: one call id on all",
    "call_split_decline": "room of two: A rings, B declines, A stays; B presses call: one call id on both",
    "call_mix_second": "restart the second person's node on CIRIS_HARNESS_MIX_BINARY (one node per build)",
    "call_mixed": "the second node on the other build: the plain call, the rejoins and the split after a decline",
}
