"""A block refuses the peer (CIRISServer#1023, #1035 step 1).

The scenario the tracker's first comment describes (the Constitution, Persist
and Edge answers of 2026-12-19), on three nodes linked by codes alone:

- A and B share a chat of two (`codes_chat`); A, B and C share a room of
  three (`codes_room3`).
- A blocks B (`PUT /v1/federation/peers/{B}/trust {"trust": "blocked",
  "refuse": true}`: the app's call with the explicit field; a plain `blocked`
  is the label only until `peer:block` is named). The answer says the refusal was written and the chat of two
  was left; the room of three was not left; A no longer lists the chat.
- While the block stands, B sends a new message in the chat of two, rings
  it, opens the chat again (a re-invitation), founds a new room and invites
  A, and adds A back as a contact after each side removed the other. None of
  it arrives at A within the quiet window. The re-invitation and the new
  room's invitation are stopped by A's own node (0.7.7, CC 3.4 rc24: "A node
  returns no room key to a sealed invitation that claims a refused peer"):
  A holds neither, and B's new room still has B alone (no room key came
  back). In the same window B's message in
  the room of three does arrive at A (a room both are in is still taken).
- A unblocks (`{"trust": "trusted"}`): the refusal is withdrawn and no room
  is rejoined. B founds a room and invites A: the invitation arrives, A
  accepts, and B's message there opens on A.

What this cannot see at the pin (reported, not asserted): whether the direct
link between A and B fell back to a forwarder (CC 5.4.6); the topology has no
forwarder, and persist 63.3's `may_show_address` reads no refusal. The
contact request (`blocked:contact_request_arrived`) is expected to FAIL until
persist's `taken_anyway` exclusion lands (CC 3.4 rc24).
Not checked by running: that B's sealed invitation reaches A's node at all
(edge carries sealed mail; the gate's log line on A, recorded as evidence,
says it did).

Run: `ciris-harness server block_peer --scenarios harness/scenarios_077`.
"""
from __future__ import annotations

import os
import time
from typing import Any, Dict, List, Optional

from ciris_harness.server.mesh import MeshError, Node, wait_for
from ciris_harness.server.scenarios import (
    Ctx,
    _direct,
    _invited,
    _people,
    _reads,
    _ringing,
    _seated,
    deliver,
)

# How long A is watched for anything of B's to arrive while the block stands.
# Long enough for a message, a ring and an invitation to cross a linked pair
# (each crosses in seconds in `codes_chat` / `call`).
QUIET_S = 60.0


def _trust(a: Node, peer: str, word: str) -> tuple:
    # Until `peer:block` is named a plain `blocked` is the label only; the real
    # block is asked for explicitly (`"refuse": true`).
    body: Dict[str, Any] = {"trust": word}
    if word == "blocked":
        body["refuse"] = True
    return a.api("PUT", f"/v1/federation/peers/{peer}/trust", body)


def _rooms(n: Node) -> List[str]:
    st, body = n.api("GET", "/v1/communities")
    rows = (body or {}).get("communities") if st == 200 and isinstance(body, dict) else None
    return [r.get("community_id") for r in (rows or []) if isinstance(r, dict)]


def _request_from(n: Node, who: str) -> Optional[Dict[str, Any]]:
    st, inv = n.api("GET", "/v1/self/invites")
    reqs = (inv or {}).get("contact_requests") if isinstance(inv, dict) else None
    return next((r for r in (reqs or []) if r.get("requester_key_id") == who), None)


def _code(n: Node) -> Optional[str]:
    st, body = n.api("GET", "/v1/self/contact-code")
    return (body or {}).get("code") if st == 200 and isinstance(body, dict) else None


def _found_and_invite(ctx: Ctx, tag: str, frm: Node, to: Node, name: str) -> Optional[str]:
    st, made = frm.api("POST", "/v1/communities", {"name": name, "private": True})
    room = (made or {}).get("community_id") if isinstance(made, dict) else None
    ctx.step(f"{tag}:found", proves=f"{frm.name} founds a room", status=st, room=room)
    if not room:
        ctx.step.fail(f"{tag}:found_NOT", "the room was not founded", [frm], r"communit|room|found",
                      seen=str(made)[:300])
        return None
    st, body = frm.api("POST", f"/v1/communities/{room}/members", {"key_id": to.person})
    ctx.step(f"{tag}:invite", proves=f"{frm.name}'s invitation to {to.name} leaves", status=st,
             body=str(body)[:200])
    if st not in (200, 201, 202):
        ctx.step.fail(f"{tag}:invite_NOT", "the invitation did not leave", [frm, to],
                      r"invit|binding|fetch|route|dial", seen=str(body)[:300])
        return None
    return room


def stage_block_peer(ctx: Ctx) -> None:
    a, b, c = _people(ctx, 3)
    wait = ctx.args.arrive_wait
    pair, room3 = ctx.values.get("room"), ctx.values.get("room3")
    if not pair or not room3:
        raise MeshError("block_peer needs codes_chat (the chat of two) and codes_room3 (the room of three) first")
    direct_before = {n.name: _direct(n) for n in (a, b)}

    # ── 1. A blocks B ─────────────────────────────────────────────────────────
    st, got = _trust(a, b.person, "blocked")
    blk = (got or {}).get("block") or {} if isinstance(got, dict) else {}
    left = blk.get("left_rooms") or []
    ctx.step("block:put", proves="A's block answers the refusal it wrote and the rooms it left", status=st,
             trust=((got or {}).get("data") or {}).get("trust") if isinstance(got, dict) else None,
             refusal_rows=blk.get("refusal_rows"), left_rooms=left, rooms_not_left=blk.get("rooms_not_left"))
    if st != 200 or not blk.get("refused") or not blk.get("refusal_rows"):
        ctx.step.fail("block:put_NOT", "the block was refused or wrote no refusal", [a],
                      r"peer block|refus|config", seen=str(got)[:400])
        raise MeshError(f"block {st}: {got}")
    if pair not in left:
        ctx.step.fail("block:left_pair_NOT", "the block did not leave the chat of two", [a],
                      r"peer block|resign|leave", left=left, not_left=blk.get("rooms_not_left"))
    if room3 in left:
        ctx.step.fail("block:left_room3", "the block left the room of three; only rooms of two are left", [a],
                      r"peer block|resign|leave", left=left)
    rooms_a = _rooms(a)
    ctx.step("block:rooms", proves="A lists the room of three and not the chat of two",
             pair_listed=pair in rooms_a, room3_listed=room3 in rooms_a)
    if pair in rooms_a or room3 not in rooms_a:
        ctx.step.fail("block:rooms_NOT", "A's room list is not the one a block leaves", [a], r"peer block|resign",
                      rooms=rooms_a)

    # ── 2. While the block stands, B reaches for A every way it has ─────────
    t_block = time.monotonic()
    text_pair = f"b to a after the block {os.urandom(3).hex()}"
    st, said = b.api("POST", f"/v1/chat/{pair}/messages", {"body": text_pair})
    ctx.step("blocked:b_says_pair", proves="B writes in the chat A left", status=st, body=str(said)[:160])
    st, rung = b.api("POST", f"/v1/chat/{pair}/call", {"alert": "ring", "video": True})
    ctx.step("blocked:b_rings_pair", proves="B rings the chat A left", status=st,
             call_id=(rung or {}).get("call_id") if isinstance(rung, dict) else None)
    st, again = b.api("POST", "/v1/chat", {"key_id": a.person})
    ctx.step("blocked:b_reopens_chat", proves="B opens the chat with A again (a re-invitation)", status=st,
             invitation_id=(again or {}).get("invitation_id") if isinstance(again, dict) else None,
             refused=(again or {}).get("invitation_refused") if isinstance(again, dict) else None)
    new_room = _found_and_invite(ctx, "blocked:b_new_room", b, a, "after the block")
    # A contact request: each removes the other, then B adds A back by code.
    st_a, _ = a.api("DELETE", f"/v1/contacts/{b.person}")
    st_b, _ = b.api("DELETE", f"/v1/contacts/{a.person}")
    code = _code(a)
    st, added = b.api("POST", "/v1/contacts", {"key_id": code}) if code else (0, "no code")
    ctx.step("blocked:b_adds_a", proves="B adds A back by code after both removed the other", status=st,
             a_removed=st_a, b_removed=st_b, body=str(added)[:160])
    text3 = f"b to the room of three during the block {os.urandom(3).hex()}"
    st, said3 = b.say(room3, text3)
    ctx.step("blocked:b_says_room3", proves="B writes in the room of three", status=st)

    # ── 3. The quiet window: nothing of B's arrives, the room of three does ──
    arrived: Dict[str, float] = {}
    deadline = t_block + max(QUIET_S, 0.0)
    while time.monotonic() < deadline or "room3" not in arrived:
        now = round(time.monotonic() - t_block, 1)
        if "pair_message" not in arrived and _reads(a, pair, text_pair):
            arrived["pair_message"] = now
        if "ring" not in arrived and _ringing(a, pair):
            arrived["ring"] = now
        if "reinvite" not in arrived and _invited(a, pair):
            arrived["reinvite"] = now
        if new_room and "new_room_invite" not in arrived and _invited(a, new_room):
            arrived["new_room_invite"] = now
        if "contact_request" not in arrived and _request_from(a, b.person):
            arrived["contact_request"] = now
        if "room3" not in arrived and _reads(a, room3, text3):
            arrived["room3"] = now
        if time.monotonic() > t_block + max(QUIET_S, wait):
            break
        time.sleep(1.0)
    for what, means in (
        ("pair_message", "B's new message in the chat A left reached A"),
        ("ring", "B's ring reached A"),
        ("reinvite", "B's re-invitation to the chat of two reached A's inbox"),
        ("new_room_invite", "B's invitation to a new room reached A's inbox"),
        ("contact_request", "B's contact request reached A's inbox"),
    ):
        if what in arrived:
            ctx.step.fail(f"blocked:{what}_arrived", means + " while the block stood", [a, b],
                          r"refus|invit|ring|contact|peer block", secs=arrived[what])
        else:
            ctx.step(f"blocked:{what}_held_off", proves=f"nothing of B's ({what}) arrived at A in "
                     f"{QUIET_S:.0f} s")
    if "room3" in arrived:
        ctx.step("blocked:room3_arrives", proves="B's row in the room of three both are in still reaches A",
                 secs=arrived["room3"])
    else:
        ctx.step.fail("blocked:room3_NOT", "B's message in the room of three never reached A: a room both are "
                      "in must still be taken", [a, b, c], r"refus|room|deliver|decrypt")
    # The gate (0.7.7): A returned no room key, so B's new room is B alone.
    if new_room:
        st_r, row = b.api("GET", f"/v1/communities/{new_room}")
        row = row if isinstance(row, dict) and row.get("community_id") else (row or {}).get("data", {}) \
            if isinstance(row, dict) else {}
        count = row.get("member_count") if isinstance(row, dict) else None
        gate_lines = a.grep(r"claims a refused peer is not held")
        ctx.step("blocked:no_room_key", proves="A's node returned no room key to B's new room (CC 3.4 rc24)",
                 member_count=count, gate_lines=len(gate_lines))
        if count != 1:
            ctx.step.fail("blocked:room_key_returned", "B's new room seated someone while A refused B: A's node "
                          "answered the invitation", [a, b], r"refus|invit|answer|room key", member_count=count)
    b.api("DELETE", f"/v1/chat/{pair}/call?left=left")
    direct_after = {n.name: _direct(n) for n in (a, b)}
    ctx.step("blocked:direct_link", proves="(evidence only) the direct-link counters before and after the block",
             before=direct_before, after=direct_after)

    # ── 4. A unblocks; B invites again and it arrives ────────────────────────
    st, un = _trust(a, b.person, "trusted")
    ub = (un or {}).get("block") or {} if isinstance(un, dict) else {}
    ctx.step("unblock:put", proves="the unblock withdraws the refusal", status=st, refused=ub.get("refused"),
             withdrawn_rows=ub.get("withdrawn_rows"))
    if st != 200 or ub.get("refused") is not False or not ub.get("withdrawn_rows"):
        ctx.step.fail("unblock:put_NOT", "the unblock did not withdraw the refusal", [a], r"peer block|withdraw",
                      seen=str(un)[:400])
        raise MeshError(f"unblock {st}: {un}")
    if pair in _rooms(a):
        ctx.step.fail("unblock:rejoined", "an unblock rejoined the chat of two; a new invitation is needed", [a],
                      r"peer block|join")
    later = _found_and_invite(ctx, "unblock:b_new_room", b, a, "after the unblock")
    if not later:
        return
    t0 = time.monotonic()
    try:
        wait_for(f"{a.name} to hold B's invitation", lambda: _invited(a, later), wait)
    except MeshError:
        ctx.step.fail("unblock:invited_NOT", "after the unblock B's invitation never reached A", [a, b],
                      r"refus|invit|deliver|envelope")
        raise
    ctx.step("unblock:invited", proves="after the unblock B's invitation arrives", secs=round(time.monotonic() - t0, 1))
    st, body = a.api("POST", f"/v1/self/invites/{later}/accept", {})
    ctx.step("unblock:accept", status=st, body=str(body)[:160])
    if st not in (200, 201, 202):
        ctx.step.fail("unblock:accept_NOT", "A could not accept B's invitation", [a], r"invit|accept|room")
        raise MeshError(f"accept {st}: {body}")
    _seated(ctx, "unblock", later, [b, a], wait)
    deliver(ctx, b, a, later, f"b to a after the unblock {os.urandom(3).hex()}", wait, label=":unblock")


STAGES = {
    "block_peer": stage_block_peer,
}

SCENARIOS = {
    "block_peer": ("trio-codes-only", ["boot", "claim", "codes", "codes_chat", "codes_room3", "block_peer"]),
}

PLANS = {
    "block_peer": "A and B share a chat of two and, with C, a room of three. A blocks B: the refusal is written, "
                  "the chat of two is left, the room of three is not. While it stands B's new message, ring, "
                  "re-invitation, invitation to a new room and contact request do not reach A, and B's message in "
                  "the room of three does. A unblocks: no room is rejoined; B invites A to a new room and it "
                  "arrives, A accepts, and B's message opens on A.",
}
