"""Both people press call again after a call (CIRISServer#1082).

Two people finish a call: the one who opened it leaves first, the other a few
milliseconds later. The opener's node keeps the call as the room's live call
(it left others in it), so on the next press it joins that call through its
row while the other node opens a new one. About 0.1 s later the first node
gives way: it leaves the old call and joins the new one. Between the leave
and the join it is in no call. On 0.7.6 and before, the join answered 200
naming the call that gave way, and a frames socket opened in that moment was
refused 409 `call.not_joined`; the app reads that refusal as the end of the
call and leaves.

`both_press_again_077` presses call on both nodes within a few milliseconds,
several rounds, the way the field did, and holds each node's socket as the app
holds it:

- the socket is opened at once after the join's 200, and it follows the call
  the JOIN named (not a call id read before or after the socket opened: the
  built-in `both_press_again` reads it before it opens the socket, and then
  closes a good socket whose label does not match, CIRISHarness#103);
- a socket refused after a 200 join is a FAIL (the app would end the call);
- on `call_replaced` the socket is closed and a new one opened for the call it
  names (CIRISClient `CallSession.startMove`); that one refused is a FAIL too;
- a call ended under a member for any other reason than `replaced` is a FAIL;
- each round ends with both nodes in ONE call, each holding a socket of that
  call, and a frame from each heard on the other's socket;
- in a call that works (both in one call, media both ways), no socket of
  either member ever carried a `stranded` event (round 2 of 0.7.7: a
  `Stranded` edge raised before the node was let in is held, and dropped when
  a leg comes up). Every JSON text message each socket reads is kept in
  `Sock.events`, and the sockets a line closed (a move, the hang-up) are kept
  in `Line.retired`, so the check covers every socket of the call, read by
  the socket's own reader thread from the moment it opened.
"""
from __future__ import annotations

import json
import os
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

from ciris_harness.server.ext import call_split_scenarios as cs
from ciris_harness.server.mesh import MeshError, Node, WebSocket, wait_for
from ciris_harness.server.scenarios import Ctx, _people, _ringing

ROUNDS = 6
BETWEEN_S = 3.0
SAME_CALL_WITHIN_S = 20.0
# A frame each way within this, once both are in one call.
HEARD_WITHIN_S = 45.0
# Each media frame carries a fixed-length tag naming its sender's line.
TAG_LEN = 15


def _tag() -> bytes:
    return b"hx-" + os.urandom(6).hex().encode()


class Sock:
    """One frames socket, for the one call it was opened for (`call_id`, the
    call the join or the `call_replaced` named). The connection is opened
    FIRST: a refusal raises here."""

    def __init__(self, n: Node, room: str, call_id: Optional[str]) -> None:
        self.ws = WebSocket(n.url, f"/v1/chat/{room}/call/frames", n.token)
        self.call_id = call_id
        self.heard: Dict[bytes, int] = {}
        self.events: List[Dict[str, Any]] = []
        self.replaced_by: Optional[str] = None
        self.ended: Optional[str] = None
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
                    key = r[1][i:i + TAG_LEN]
                    self.heard[key] = self.heard.get(key, 0) + 1
                continue
            try:
                ev = json.loads(r[1])
            except Exception:  # noqa: BLE001
                continue
            if not isinstance(ev, dict):
                continue
            ev["_t"] = round(time.monotonic() - self.t0, 2)
            self.events.append(ev)
            if ev.get("type") == "call_replaced":
                self.replaced_by = ev.get("call_id")
            elif ev.get("type") in ("call_ended", "call_full"):
                self.ended = ev.get("ended") or ev.get("type")

    @property
    def over(self) -> bool:
        return self.replaced_by is not None or self.ended is not None or not self.alive

    def send(self, tag: bytes) -> None:
        try:
            # call_frames VERSION 1, codec 0x01 (video), base layer.
            self.ws.send(0x2, bytes([1, 0x01, 0, 0, 0]) + tag + b"-" + os.urandom(400))
        except Exception:  # noqa: BLE001
            self.alive = False

    def close(self) -> None:
        self.stop.set()
        try:
            self.ws.close()
        except Exception:  # noqa: BLE001
            pass
        self.th.join(timeout=3)


class Line:
    """A member's call as the app holds it: the join's answer, the socket of
    the call it is in, and every socket move (`call_replaced`)."""

    def __init__(self, n: Node, room: str) -> None:
        self.n, self.room = n, room
        self.tag = _tag()
        self.sock: Optional[Sock] = None
        self.joined: Optional[str] = None
        self.status: Optional[int] = None
        self.pressed_at = 0.0
        self.answered_at = 0.0
        self.refused: List[str] = []
        self.moves: List[Tuple[Optional[str], Optional[str]]] = []
        self.thrown_out: Optional[str] = None
        self.join_sock_replaced: Optional[str] = None
        self.retired: List[Sock] = []

    def events(self) -> List[Dict[str, Any]]:
        """Every JSON event read on every socket of this line, in order."""
        socks = self.retired + ([self.sock] if self.sock else [])
        return [e for s in socks for e in s.events]

    def press(self, alert: Optional[str] = "ring") -> None:
        """POST the join; on 200 open the socket AT ONCE, for the call the
        join named."""
        body: Dict[str, Any] = {"video": True}
        if alert:
            body["alert"] = alert
        self.pressed_at = time.monotonic()
        st, j = self.n.api("POST", f"/v1/chat/{self.room}/call", body)
        self.answered_at = time.monotonic()
        self.status = st
        j = j if isinstance(j, dict) else {}
        self.joined = j.get("call_id")
        if st == 200:
            self._open(self.joined)

    def _open(self, call_id: Optional[str]) -> None:
        try:
            self.sock = Sock(self.n, self.room, call_id)
        except Exception as e:  # noqa: BLE001
            self.sock = None
            self.refused.append(str(e)[:240])

    def follow(self) -> None:
        """The app's move: the node said this socket's call gave way to
        another; close it and open one for the call it named. A call ended
        for any other reason is the end of this member's call."""
        s = self.sock
        if s is None or not s.over:
            return
        if s.replaced_by:
            if self.join_sock_replaced is None and s.call_id == self.joined:
                self.join_sock_replaced = s.replaced_by
            self.moves.append((s.call_id, s.replaced_by))
            s.close()
            self.retired.append(s)
            self._open(s.replaced_by)
        elif self.thrown_out is None:
            self.thrown_out = s.ended or "socket_lost"

    def heard_from(self, other: "Line") -> int:
        return self.sock.heard.get(other.tag, 0) if self.sock else 0

    def hang_up(self) -> None:
        """What the app does to leave: DELETE the call, then close its socket."""
        self.n.api("DELETE", f"/v1/chat/{self.room}/call?left=left")
        if self.sock:
            self.sock.close()
            self.retired.append(self.sock)
            self.sock = None


def _opener(nodes: List[Node]) -> Optional[Node]:
    """The node that opened the call it joined last (its field log line)."""
    for n in nodes:
        last = n.grep(r"ciris_field: call joined")[-1:]
        if last and "opened=true" in last[0]:
            return n
    return None


def _leave_opener_first(ctx: Ctx, tag: str, lines: List[Line]) -> None:
    """The field's order: the opener leaves while the other is still in the
    call, the other a few milliseconds later."""
    nodes = [ln.n for ln in lines]
    first = _opener(nodes)
    order = sorted(lines, key=lambda ln: 0 if ln.n is first else 1)
    for ln in order:
        ln.hang_up()
    ctx.step(f"{tag}:left", proves="the opener leaves first, the other right after",
             order=[ln.n.name for ln in order], opener=first.name if first else None)


def _talk(ctx: Ctx, tag: str, lines: List[Line], room: str, cid: str) -> bool:
    """Every line holds a socket of call `cid` and hears a frame from every
    other line on it."""
    nodes = [ln.n for ln in lines]
    deadline = time.monotonic() + min(ctx.args.arrive_wait, HEARD_WITHIN_S)

    def got() -> Dict[str, Dict[str, int]]:
        return {a.n.name: {b.n.name: a.heard_from(b) for b in lines if b is not a} for a in lines}

    while time.monotonic() < deadline:
        for ln in lines:
            ln.follow()
            if ln.sock:
                ln.sock.send(ln.tag)
        if all(c > 0 for v in got().values() for c in v.values()) and all(
                ln.sock and ln.sock.call_id == cid for ln in lines):
            break
        time.sleep(0.2)
    g = got()
    held = {ln.n.name: cs._short(ln.sock.call_id) if ln.sock else None for ln in lines}
    ok = all(c > 0 for v in g.values() for c in v.values()) and all(ln.sock and ln.sock.call_id == cid for ln in lines)
    ctx.step(f"{tag}:heard", proves="each member holds a socket of the one call and hears the other on it",
             ok=ok, frames=g, sockets_of=held, call_id=cs._short(cid))
    if not ok:
        ctx.step.fail(f"{tag}:heard_NOT", "a member is not on a socket of the call both are in, or a member's "
                      "frames never reached the other", nodes, r"call|frame|socket|gives way|replaced",
                      frames=g, sockets_of=held, call_id=cs._short(cid),
                      events={ln.n.name: [e.get("type") for e in (ln.sock.events if ln.sock else [])][-12:]
                              for ln in lines})
    return ok


def _check_line(ctx: Ctx, tag: str, ln: Line, others: List[Node], cid: Optional[str]) -> None:
    nodes = [ln.n] + others
    if ln.status != 200:
        ctx.step.fail(f"{tag}:join_NOT:{ln.n.name}", "the press was not answered 200", nodes, r"call",
                      status=ln.status)
        return
    if ln.refused:
        ctx.step.fail(f"{tag}:socket_refused_NOT:{ln.n.name}", "a frames socket opened after a 200 join (or after "
                      "the node's own call_replaced) was refused: the app ends the call here (CIRISServer#1082)",
                      nodes, r"call: (joined|joining|left)|gives way|joined the other call|not_joined",
                      refusals=ln.refused, joined=cs._short(ln.joined), moves=ln.moves)
    if ln.thrown_out:
        ctx.step.fail(f"{tag}:thrown_out_NOT:{ln.n.name}", "the member's call ended under it (not a give-way)",
                      nodes, r"call: (joined|joining|left)|gives way|ended", ended=ln.thrown_out)
    # The join named a call the node is not in at the end, and the socket of
    # that call never said it gave way: the join answered for a call the node
    # was leaving or had left.
    if cid and ln.joined and ln.joined != cid and ln.join_sock_replaced != cid:
        ctx.step.fail(f"{tag}:join_named_left_call_NOT:{ln.n.name}", "the join answered 200 naming a call the "
                      "node was leaving or had left (CIRISServer#1082)", nodes,
                      r"call: (joined|joining|left)|gives way|joined the other call|live call",
                      joined=cs._short(ln.joined), call_id=cs._short(cid), moves=ln.moves)


def _never_stranded(ctx: Ctx, tag: str, lines: List[Line]) -> None:
    """In a call that works, no socket of either member read `stranded`."""
    seen = {ln.n.name: [(e.get("type"), e.get("_t")) for e in ln.events()
                        if e.get("type") in ("stranded", "stranded_over")] for ln in lines}
    ok = not any(t == "stranded" for v in seen.values() for t, _ in v)
    ctx.step(f"{tag}:never_stranded", proves="no socket of a working call of two carried `stranded`",
             ok=ok, seen=seen)
    if not ok:
        ctx.step.fail(f"{tag}:never_stranded_NOT", "a `stranded` reached the app in a call that worked: the app "
                      "draws a Rejoin line for nothing", [ln.n for ln in lines],
                      r"call stranded|call started|call waiting|LegUp", seen=seen)


def stage_both_press_again_077(ctx: Ctx) -> None:
    room = ctx.values.get("room")
    if not room:
        ctx.step.fail("both077:no_room_NOT", "this stage follows a chat both people are seated in", [])
        return
    a, b = _people(ctx, 2)
    nodes = [a, b]
    wait = min(ctx.args.arrive_wait, 60)

    # The call before: A rings, B hears it and answers.
    la, lb = Line(a, room), Line(b, room)
    la.press("ring")
    try:
        wait_for(f"{b.name} to hear the ring", lambda: _ringing(b, room), wait, every=0.5)
    except MeshError:
        ctx.step.fail("both077:before:ring_NOT", "the ring never arrived", nodes, r"ring|call")
    lb.press(None)
    cid = cs._same_call(ctx, "both077:before", nodes, room, 30)
    for ln in (la, lb):
        _check_line(ctx, "both077:before", ln, [x for x in nodes if x is not ln.n], cid)
    if cid and _talk(ctx, "both077:before", [la, lb], room, cid):
        _never_stranded(ctx, "both077:before", [la, lb])
    _leave_opener_first(ctx, "both077:before", [la, lb])

    for i in range(ROUNDS):
        tag = f"both077:{i}"
        time.sleep(BETWEEN_S)
        lines = [Line(a, room), Line(b, room)]
        gate = threading.Barrier(len(lines))

        def press(ln: Line) -> None:
            gate.wait()
            ln.press("ring")

        ts = [threading.Thread(target=press, args=(ln,)) for ln in lines]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        skew_ms = round(abs(lines[0].pressed_at - lines[1].pressed_at) * 1000, 1)
        ctx.step(f"{tag}:pressed", proves="both press call within a few milliseconds",
                 skew_ms=skew_ms,
                 answers={ln.n.name: {"status": ln.status, "call_id": cs._short(ln.joined),
                                      "ms": round((ln.answered_at - ln.pressed_at) * 1000),
                                      "socket": ln.sock is not None} for ln in lines})
        # The app's sockets keep following their calls while the nodes settle.
        end = time.monotonic() + 3.0
        while time.monotonic() < end:
            for ln in lines:
                ln.follow()
            time.sleep(0.05)
        cid = cs._same_call(ctx, tag, nodes, room, SAME_CALL_WITHIN_S)
        if cid and _talk(ctx, tag, lines, room, cid):
            _never_stranded(ctx, tag, lines)
        for ln in lines:
            ln.follow()
            _check_line(ctx, tag, ln, [x for x in nodes if x is not ln.n], cid)
        ctx.step(f"{tag}:moves", moves={ln.n.name: [(cs._short(x), cs._short(y)) for x, y in ln.moves]
                                        for ln in lines},
                 gave_way=[ln.n.name for ln in lines if ln.moves])
        _leave_opener_first(ctx, tag, lines)


_PAIR = ["boot", "claim", "codes", "codes_chat"]
STAGES = {"both_press_again_077": stage_both_press_again_077}
SCENARIOS: Dict[str, Tuple[str, List[str]]] = {
    "both_press_again_077": ("pair-codes-only", _PAIR + ["both_press_again_077"]),
}
PLANS = {
    "both_press_again_077": "after a call (the opener leaves first), both press call within milliseconds, six "
                            "rounds: no socket refused after a 200 join, no join naming a call the node left, "
                            "both in one call, each hears the other on a socket of that call",
}
