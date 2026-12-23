"""0.7.7: connect requests that outlive their caller (feature
`contacts:connect-request`), and one side's log that tells the story.

Loaded with `ciris-harness server <scenario> --scenarios harness/scenarios_077`.
Every scenario asserts from ONE node's log, as whoever gets that log alone
would have to: the stage by its word and the reason by its id.

- `connect_caller_leaves`: Alice's app asks to open a chat with Bob and goes
  away as soon as the request exists. Bob's invitation still arrives, under the
  id Alice's app gave. Alice's log says that the call started, that the caller
  went away, and how the request went on; Bob's log says that it arrived, with
  Alice's id.
- `connect_key_late`: Alice asks for Bob by his ID before Bob's node was
  announced: the serve node holds no key of his. The request stays open
  (`finding_keys`), says what the serve node answered, and goes by itself after
  Bob announced. Nobody presses anything again.
- `connect_restart_midway`: the same, and Alice's node is killed while it looks.
  After the start the same request goes on and the invitation arrives.
- `connect_inviter_away`: Bob's invitation from Alice is there; her node is down
  when he says yes. The mail node keeps his answer, and he is let in after her
  node is back.
- `connect_blocked`: Bob blocked Alice (`"refuse": true`). To Alice her request
  looks delivered (or held for him); Bob's owner reads that it came and why it
  is not shown; neither Alice's answers nor her log hold a word of it.

What this cannot see: a store so busy that offered rows are dropped on the way
(the field case's own cause). `tests/connect_requests_v077.rs` holds the store
itself for a minute after the offer
(`the_rows_are_offered_and_land_a_minute_later`).
"""
from __future__ import annotations

import http.client
import json
import select
import time
from typing import Any, Dict, List, Optional
from urllib.parse import quote, urlsplit

from ciris_harness.server.mesh import MeshError, Node, wait_for
from ciris_harness.server.scenarios import Ctx, _invited, _people

LINES = r"connect request|POST /v1/chat|a node linked and was refused"
# A serve node that answered is asked again after a minute at the earliest, then
# 60, 120 and 240 s later: long enough for two of those after the other side has
# announced.
LATE_WAIT = 300.0


def _entries(n: Node, person: str, direction: str) -> List[Dict[str, Any]]:
    st, body = n.api("GET", f"/v1/contacts/connect-requests?key_id={quote(person, safe=':')}")
    rows = (body or {}).get("requests") if st == 200 and isinstance(body, dict) else None
    return [r for r in (rows or []) if r.get("direction") == direction]


def _out(n: Node, person: str) -> Optional[Dict[str, Any]]:
    rows = _entries(n, person, "out")
    return rows[0] if rows else None


def _send(n: Node, path: str, body: Dict[str, Any], call_id: str) -> http.client.HTTPConnection:
    """Send a POST with the app's request id and return without its answer."""
    where = urlsplit(n.url)
    c = http.client.HTTPConnection(where.hostname or "127.0.0.1", where.port, timeout=60)
    c.request("POST", path, body=json.dumps(body), headers={
        "Content-Type": "application/json", "Authorization": f"Bearer {n.token}", "x-ciris-request-id": call_id})
    return c


def _answer(c: http.client.HTTPConnection) -> tuple:
    r = c.getresponse()
    raw = r.read().decode(errors="replace")
    c.close()
    try:
        return r.status, json.loads(raw or "{}")
    except ValueError:
        return r.status, {"raw": raw[:300]}


def _line(ctx: Ctx, step: str, n: Node, pattern: str, proves: str, since_start: bool = False) -> bool:
    """`n`'s own log holds a line of `pattern`."""
    hits = n.grep(pattern, since_start=since_start)
    if hits:
        ctx.step(step, proves=proves, node=n.name, line=hits[-1][-420:])
        return True
    ctx.step.fail(step + "_NOT", f"{n.name}'s log alone does not say it: {proves}", [n], LINES, wanted=pattern)
    return False


def _arrives(ctx: Ctx, tag: str, a: Node, b: Node, room: str, call_id: str, wait: float) -> None:
    """The invitation reaches `b`, and both sides call it by the same id."""
    t0 = time.monotonic()
    try:
        wait_for(f"{b.name} to hold {a.name}'s invitation", lambda: _invited(b, room), wait)
    except MeshError:
        ctx.step.fail(f"{tag}:arrived_NOT", "the invitation never arrived", [a, b], LINES, entry=_out(a, b.person))
        raise
    there = _entries(b, a.person, "in")
    ctx.step(f"{tag}:arrived", proves="the invitation arrived with nobody asking again",
             secs=round(time.monotonic() - t0, 1), at_b=there[:1])
    if not there or there[0].get("request_id") != call_id or there[0].get("stage") != "arrived":
        ctx.step.fail(f"{tag}:same_id_NOT", "the receiver must know the request by the sender's id", [b], LINES, seen=there)
    _line(ctx, f"{tag}:log_there", b, rf"connect request {call_id} from \S+ an invitation arrived",
          "the receiver's log says the invitation arrived, with the sender's request id")
    _line(ctx, f"{tag}:log_shown", b, rf"connect request {call_id} from \S+ it is shown",
          "the receiver's log says it is shown to its owner")


def _settles(ctx: Ctx, tag: str, a: Node, b: Node, call_id: str, wait: float) -> None:
    """The sender's entry and log say a mail node or Bob's own node took it."""
    try:
        e = wait_for("the sender to hear what became of it",
                     lambda: (lambda x: x if x and x.get("stage") in ("held_for_them", "delivered") else None)(_out(a, b.person)),
                     wait, every=1)
        ctx.step(f"{tag}:taken", proves="the sender knows a mail node or the other's node took it", stage=e.get("stage"))
    except MeshError:
        ctx.step.fail(f"{tag}:taken_NOT", "the sender never heard what became of the invitation", [a], LINES,
                      entry=_out(a, b.person))
        raise
    _line(ctx, f"{tag}:log_here", a, rf"connect request {call_id} to \S+ (held_for_them|delivered), \d+ s",
          "the sender's log names the stage and the seconds")


# ── connect_caller_leaves ───────────────────────────────────────────────────


def stage_connect_caller_leaves(ctx: Ctx) -> None:
    a, b = _people(ctx, 2)
    wait = max(ctx.args.arrive_wait, 120)
    c = _send(a, "/v1/chat", {"key_id": b.person}, "leaves01")
    e = wait_for("the request to exist", lambda: _out(a, b.person), 60, every=0.05)
    answered = bool(select.select([c.sock], [], [], 0)[0])
    c.close()
    ctx.step("connect_leaves:gone", proves="the app goes away as soon as the node has the request",
             request=e.get("request_id"), stage=e.get("stage"), answered_before=answered)
    if e.get("request_id") != "leaves01":
        ctx.step.fail("connect_leaves:id_NOT", "the request must go by the app's id", [a], LINES, entry=e)
    room = wait_for("the room", lambda: (_out(a, b.person) or {}).get("community_id"), 60, every=1)
    _arrives(ctx, "connect_leaves", a, b, room, "leaves01", wait)
    _settles(ctx, "connect_leaves", a, b, "leaves01", wait)
    _line(ctx, "connect_leaves:log_started", a, r"POST /v1/chat \(call leaves01\): started",
          "the sender's log says the call started")
    if not answered:
        _line(ctx, "connect_leaves:log_gone", a, r"POST /v1/chat \(call leaves01\): the caller went away before the answer",
              "the sender's log says the caller went away, and how far the work was")
    # The second press joins what was begun: one room for the two.
    st, again = _answer(_send(a, "/v1/chat", {"key_id": b.person, "connect_request": True}, "leaves02"))
    ctx.step("connect_leaves:again", proves="a second press joins the request and founds nothing", status=st,
             same_room=(again or {}).get("community_id") == room,
             request=((again or {}).get("request") or {}).get("request_id"))
    if st != 200 or again.get("community_id") != room or (again.get("request") or {}).get("request_id") != "leaves01":
        ctx.step.fail("connect_leaves:again_NOT", "a second press must join the open request", [a], LINES, seen=str(again)[:400])


# ── connect_key_late, connect_restart_midway ────────────────────────────────


def _asks_too_early(ctx: Ctx, tag: str, call_id: str) -> str:
    """Alice asks for Bob while no serve node holds a key of his. The room."""
    a, b = _people(ctx, 2)
    for n in (a, b):
        n.node_code()
    st, v = _answer(_send(a, "/v1/chat", {"key_id": b.person, "connect_request": True}, call_id))
    room = (v or {}).get("community_id")
    ctx.step(f"{tag}:asked", proves="the call answers as soon as the room is there", status=st, room=room,
             state=(v or {}).get("state"), request=(v or {}).get("request"))
    if st not in (200, 202) or not (v or {}).get("request"):
        ctx.step.fail(f"{tag}:asked_NOT", "the call must answer with the request", [a], LINES, seen=str(v)[:400])
        raise MeshError(f"no request: {st} {v}")

    def looked() -> Optional[Dict[str, Any]]:
        e = _out(a, b.person)
        return e if e and e.get("stage") == "finding_keys" and (e.get("tries") or 0) >= 1 else None

    try:
        e = wait_for("a first try with no key", looked, 90, every=1)
    except MeshError:
        ctx.step.fail(f"{tag}:looking_NOT", "with no key of the other's anywhere the request must stay open", [a], LINES,
                      entry=_out(a, b.person))
        raise
    serve = [w for w in (e.get("waits_on") or []) if w.get("who") == "serve_node"]
    ctx.step(f"{tag}:looking", proves="the request stays open and says what the serve node answered", tries=e.get("tries"),
             reason=e.get("reason_id"), waits_on=e.get("waits_on"), next_try_at=e.get("next_try_at"))
    if not serve or not e.get("reason_id") or not e.get("next_try_at"):
        ctx.step.fail(f"{tag}:looking_words_NOT", "the entry must name the serve node's answer, a reason and the next try",
                      [a], LINES, entry=e)
    _line(ctx, f"{tag}:log_looking", a, rf"connect request {call_id} to \S+ finding_keys, \d+ s; .*\(connect\.\w+\); serve node",
          "the sender's log names the stage, the reason and what the serve node answered")
    return room or wait_for("the room", lambda: (_out(a, b.person) or {}).get("community_id"), 60, every=1)


def _announce(ctx: Ctx, tag: str, n: Node) -> None:
    st, body = n.api("POST", "/v1/federation/announce", {})
    ctx.step(f"{tag}:announced", proves=f"{n.name}'s details become available, after the request was made", status=st)
    if st not in (200, 201):
        raise MeshError(f"announce {st}: {body}")


def stage_connect_key_late(ctx: Ctx) -> None:
    a, b = _people(ctx, 2)
    room = _asks_too_early(ctx, "connect_late", "keylate1")
    _announce(ctx, "connect_late", b)
    _arrives(ctx, "connect_late", a, b, room, "keylate1", max(ctx.args.arrive_wait, LATE_WAIT))
    _settles(ctx, "connect_late", a, b, "keylate1", ctx.args.arrive_wait)
    st, body = b.api("POST", f"/v1/self/invites/{room}/accept", {})
    ctx.step("connect_late:accept", proves="Bob says yes", status=st)
    try:
        wait_for("the request to be accepted",
                 lambda: True if (_out(a, b.person) or {}).get("stage") == "accepted" else None, ctx.args.arrive_wait)
        ctx.step("connect_late:accepted", proves="the sender's entry comes to `accepted`")
    except MeshError:
        ctx.step.fail("connect_late:accepted_NOT", "the yes never reached the sender's entry", [a, b], LINES,
                      entry=_out(a, b.person), accept=str(body)[:200])


def stage_connect_restart_midway(ctx: Ctx) -> None:
    a, b = _people(ctx, 2)
    room = _asks_too_early(ctx, "connect_restart", "midway01")
    a.kill()
    ctx.step("connect_restart:killed", proves=f"{a.name}'s node is killed while the request looks for a key")
    _announce(ctx, "connect_restart", b)
    secs = a.start(health_timeout=ctx.args.ready_wait)
    e = wait_for("the kept request", lambda: _out(a, b.person), 60, every=1)
    ctx.step("connect_restart:back", proves="after the start it is the same request", secs=secs, entry=e)
    if e.get("request_id") != "midway01" or e.get("community_id") != room:
        ctx.step.fail("connect_restart:back_NOT", "a restart must keep the request and its room", [a], LINES, entry=e)
    _line(ctx, "connect_restart:log_goes_on", a, r"connect request midway01 to \S+ .*it goes on after a restart",
          "the log of the new start says the request goes on", since_start=True)
    _arrives(ctx, "connect_restart", a, b, room, "midway01", max(ctx.args.arrive_wait, LATE_WAIT))
    _settles(ctx, "connect_restart", a, b, "midway01", ctx.args.arrive_wait)
    st, body = a.api("GET", "/v1/communities")
    pairs = [r.get("community_id") for r in ((body or {}).get("communities") or []) if r.get("chat_with") == b.person]
    ctx.step("connect_restart:one_room", proves="the restart founded no second room", rooms=pairs)
    if pairs != [room]:
        ctx.step.fail("connect_restart:one_room_NOT", "one room for the two, before and after the restart", [a],
                      r"chat|room|found", rooms=pairs)


# ── connect_inviter_away ────────────────────────────────────────────────────


def _two_in(n: Node, room: str) -> Optional[bool]:
    st, v = n.api("GET", f"/v1/communities/{room}")
    row = v if isinstance(v, dict) and "community_id" in v else ((v or {}).get("data") or {})
    return True if st == 200 and row.get("member_count") == 2 else None


def stage_connect_inviter_away(ctx: Ctx) -> None:
    a, b = _people(ctx, 2)
    wait = max(ctx.args.arrive_wait, 120)
    st, v = _answer(_send(a, "/v1/chat", {"key_id": b.person, "connect_request": True}, "away0001"))
    room = (v or {}).get("community_id") or wait_for("the room", lambda: (_out(a, b.person) or {}).get("community_id"), 60, every=1)
    ctx.step("connect_away:asked", status=st, room=room)
    _arrives(ctx, "connect_away", a, b, room, "away0001", wait)
    a.kill()
    ctx.step("connect_away:down", proves=f"{a.name}'s node is down when the yes is said")
    st, body = b.api("POST", f"/v1/self/invites/{room}/accept", {})
    ctx.step("connect_away:accept", proves="Bob says yes", status=st)
    if st != 200:
        raise MeshError(f"accept {st}: {body}")
    time.sleep(20)
    secs = a.start(health_timeout=ctx.args.ready_wait)
    try:
        wait_for("Bob to be let in", lambda: _two_in(a, room), max(wait, 240), every=2)
        wait_for("Bob to read himself in", lambda: _two_in(b, room), wait, every=2)
        ctx.step("connect_away:in", proves="he is let in once her node is back; nobody presses anything", start_secs=secs)
    except MeshError:
        ctx.step.fail("connect_away:in_NOT", "a yes said while the inviter was away must still count", [a, b],
                      LINES + r"|a yes from|answer not acted on|binding", entry=_out(a, b.person))
        raise


# ── connect_blocked ─────────────────────────────────────────────────────────


def stage_connect_blocked(ctx: Ctx) -> None:
    a, b = _people(ctx, 2)
    st, got = b.api("PUT", f"/v1/federation/peers/{a.person}/trust", {"trust": "blocked", "refuse": True})
    ctx.step("connect_blocked:put", proves="Bob blocks Alice", status=st,
             refused=((got or {}).get("block") or {}).get("refused") if isinstance(got, dict) else None)
    if st != 200:
        raise MeshError(f"block {st}: {got}")
    st, v = _answer(_send(a, "/v1/chat", {"key_id": b.person, "connect_request": True}, "blocked1"))
    ctx.step("connect_blocked:asked", status=st, room=(v or {}).get("community_id"))
    _settles(ctx, "connect_blocked", a, b, "blocked1", max(ctx.args.arrive_wait, 120))
    try:
        there = wait_for("Bob's owner to be told", lambda: (_entries(b, a.person, "in") or [None])[0], ctx.args.arrive_wait)
    except MeshError:
        ctx.step.fail("connect_blocked:told_NOT", "Bob's owner must be able to read that it came", [b], LINES)
        raise
    ok = there.get("stage") == "not_shown" and there.get("reason_id") == "connect.in_blocked" \
        and there.get("request_id") == "blocked1"
    ctx.step("connect_blocked:told", proves="Bob's owner reads that it came and why it is not shown", entry=there)
    if not ok:
        ctx.step.fail("connect_blocked:told_words_NOT", "the entry must be not_shown, connect.in_blocked, under Alice's id",
                      [b], LINES, entry=there)
    if _invited(b, (v or {}).get("community_id") or "no room"):
        ctx.step.fail("connect_blocked:listed", "a blocked person's invitation is in the list", [b], LINES)
    _line(ctx, "connect_blocked:log_there", b, r"connect request blocked1 from \S+ it is NOT shown: .*\(connect\.in_blocked\)",
          "Bob's log says it came, that it is not shown, and why")
    # Nothing of it reaches Alice: not her entry, not her log.
    time.sleep(20)
    e = _out(a, b.person) or {}
    leaks = [x for x in a.grep(r"connect request blocked1") if "in_blocked" in x or "NOT shown" in x]
    ctx.step("connect_blocked:sender", proves="to the sender a block looks like a delivery", stage=e.get("stage"),
             reason=e.get("reason_id"), leaks=len(leaks), her_in=_entries(a, b.person, "in"))
    if e.get("stage") not in ("delivered", "held_for_them") or e.get("reason_id") or leaks or _entries(a, b.person, "in"):
        ctx.step.fail("connect_blocked:sender_NOT", "the sender's node was told something of the block", [a], LINES,
                      entry=e, leaks=leaks[-3:])


STAGES = {
    "connect_caller_leaves": stage_connect_caller_leaves,
    "connect_key_late": stage_connect_key_late,
    "connect_restart_midway": stage_connect_restart_midway,
    "connect_inviter_away": stage_connect_inviter_away,
    "connect_blocked": stage_connect_blocked,
}

SCENARIOS = {
    # Each person linked to the canonical only, as two phones are; it is the
    # serve node that is asked and the mail node that holds.
    "connect_caller_leaves": ("pair-hidden-via-canonical", ["boot", "claim", "contact_request", "connect_caller_leaves"]),
    "connect_key_late": ("pair-hidden-via-canonical", ["boot", "claim", "connect_key_late"]),
    "connect_restart_midway": ("pair-hidden-via-canonical", ["boot", "claim", "connect_restart_midway"]),
    "connect_inviter_away": ("pair-hidden-via-canonical", ["boot", "claim", "contact_request", "connect_inviter_away"]),
    "connect_blocked": ("pair-hidden-via-canonical", ["boot", "claim", "contact_request", "connect_blocked"]),
}

PLANS = {
    "connect_caller_leaves": "Alice's app asks to open a chat and goes away at once; the invitation still arrives under "
                             "her id; each side's log tells its half; a second press joins",
    "connect_key_late": "Alice asks for Bob before any serve node holds a key of his; the request stays open, says why, "
                        "and goes by itself once he announced; he accepts",
    "connect_restart_midway": "the same, with Alice's node killed while it looks: the same request goes on after the start",
    "connect_inviter_away": "Bob says yes while Alice's node is down: the mail node keeps his answer, and he is let in after "
                            "her node is back",
    "connect_blocked": "Bob blocked Alice: to her the request looks delivered; his owner reads that it came and why it is "
                       "not shown; nothing of it is in her answers or her log",
}
