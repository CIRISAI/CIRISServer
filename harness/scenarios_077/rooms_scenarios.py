"""A PERSON CAN ALWAYS LEAVE A ROOM (CIRISServer#1071), in every state, on
real nodes; and the refusals the app's cards key on (CIRISServer#1072).

The owner, 2026-12-21: "make sure the user can always leave a room, that is
the only reason it is safe without the full moderation/block features
active". Every leave stage asserts the same five things (`_left`, `_gone`,
`_back`):

1. the leave answers 200 (and a second leave answers 200 too);
2. the leaver's own room list no longer shows the room, and the room's
   routes answer 404 `community.left` (never 409 `community.seating`);
3. every other member reachable reads the leaver gone (one member fewer);
4. no later row of the room is the leaver's: the leaver's room key is off
   every other member's roster, and the next message is written under a new
   epoch (the room's keys turned, the leaver is granted none of it);
5. the leaver can be invited again: a NEW invitation, held in the inbox, and
   no room in the list until they accept it (no automatic rejoin); once they
   accept, they are back under a new room key.

Stages (each after the built-in stages that seat its room):

- `leave_room3`: a member of a room of three leaves (after `codes_room3`).
- `leave_pair`: one side of a chat of two leaves (after `codes_chat`).
- `leave_decline`: an invitation declined before it is accepted; the same
  inviter asking again is NOT shown (until block is served, #1035).
- `leave_seating`: the invitation accepted and the room left at once, while
  the seat is still being confirmed.
- `leave_others_offline`: the only other member's node is DOWN when the
  person leaves: the leave answers at once and the room is gone locally; the
  resignation reaches the other member when its node is back.
- `leave_cut_off`: the issue's case, the LEAVER's node cut off (every wire of
  it dropped while its API answers, `wired-pair-hidden`); the others read it
  gone when the links return.
- `leave_device`: the person's second device (joined by the add-device code)
  leaves; the person's first device follows (after `later_chat`).
- `leave_call`: a member leaves a room while in its live call: the call
  ends on the leaver's node.
- `leave_self_room`: a leave of the person's own notes room answers 200
  `own_notes` and changes nothing.
- `add_refusals` (#1072): adding someone already in the room answers 409
  `community.already_member`; a person reading a room their node holds but
  they are not in answers 403 `chat.not_a_member`.
"""
from __future__ import annotations

import os
import time
from typing import Any, Dict, List, Optional

from ciris_harness.server.mesh import MeshError, Node, wait_for
from ciris_harness.server.scenarios import Ctx, _invited, _linked_to, _people, _utc

LEFT_AT_ONCE_S = 15.0
QUIET_S = 20.0
# How long the leaver's links stay cut in `leave_cut_off`.
CUT_S = 45.0


def _row(n: Node, room: str) -> Dict[str, Any]:
    st, row = n.api("GET", f"/v1/communities/{room}")
    if st != 200 or not isinstance(row, dict):
        return {"status": st, "reason_id": (row or {}).get("reason_id") if isinstance(row, dict) else None}
    return row if row.get("community_id") else (row.get("data") or {})


def _lists(n: Node, room: str) -> bool:
    st, body = n.api("GET", "/v1/communities")
    rows = (body or {}).get("communities") or [] if st == 200 and isinstance(body, dict) else []
    return any(isinstance(r, dict) and r.get("community_id") == room for r in rows)


def _count(n: Node, room: str) -> Optional[int]:
    n.api("GET", "/v1/self/invites")  # advances a pending seat on a node with no mail loop
    return _row(n, room).get("member_count")


def _members(n: Node, room: str) -> List[str]:
    return [m.get("key_id") for m in _row(n, room).get("members") or [] if isinstance(m, dict)]


def _epoch(n: Node, room: str) -> Optional[int]:
    st, body = n.api("GET", f"/v1/chat/{room}/messages")
    return (body or {}).get("epoch") if st == 200 and isinstance(body, dict) else None


def _reason(n: Node, method: str, path: str, body: Any = None) -> tuple:
    st, got = n.api(method, path, body)
    return st, (got or {}).get("reason_id") if isinstance(got, dict) else None


def _voice_pending(members: List[Node], room: str) -> int:
    """Every pending widening a member may voice, voiced (an admission past
    the founder waits on the seated members' voices)."""
    n_voiced = 0
    for m in members:
        st, pend = m.api("GET", f"/v1/chat/{room}/pending")
        for p in (pend or {}).get("pending", []) if st == 200 and isinstance(pend, dict) else []:
            pid = p.get("row") or p.get("attestation_id")
            if pid and p.get("may_voice") and p.get("leaf") == "widening":
                m.api("POST", f"/v1/chat/{room}/pending/{pid}/voice", {})
                n_voiced += 1
    return n_voiced


def _left(ctx: Ctx, tag: str, leaver: Node, room: str) -> Optional[Dict[str, Any]]:
    """(1) and (2): the leave answers success, at once; the room is gone from
    the leaver's list and its routes answer community.left."""
    t0 = time.monotonic()
    st, body = leaver.api("POST", f"/v1/communities/{room}/leave", {})
    secs = round(time.monotonic() - t0, 1)
    ctx.step(f"{tag}:left", proves="the leave answers success", status=st, secs=secs,
             state=(body or {}).get("state") if isinstance(body, dict) else None,
             everywhere=(body or {}).get("everywhere") if isinstance(body, dict) else None)
    if st != 200:
        ctx.step.fail(f"{tag}:left_NOT", "the leave was refused: a person can always leave a room", [leaver],
                      r"resign|leave|left", answer=str(body)[:300])
        return None
    if secs > LEFT_AT_ONCE_S:
        ctx.step.fail(f"{tag}:left_at_once_NOT", f"the leave took {secs} s: it must not wait on the room", [leaver],
                      r"resign|leave|left", secs=secs)
    listed = _lists(leaver, room)
    ctx.step(f"{tag}:gone_from_list", proves="the leaver's own room list no longer shows the room", listed=listed)
    if listed:
        ctx.step.fail(f"{tag}:gone_from_list_NOT", "the room is still in the leaver's list", [leaver], r"left|leave")
    told = [_reason(leaver, "GET", f"/v1/chat/{room}/messages"),
            _reason(leaver, "POST", f"/v1/chat/{room}/messages", {"body": "after leaving"})]
    ok = all(t == (404, "community.left") for t in told)
    ctx.step(f"{tag}:told_left", proves="a read and a send after leaving answer 404 community.left, never "
             "community.seating", seen=told)
    if not ok:
        ctx.step.fail(f"{tag}:told_left_NOT", "the room's routes must answer community.left after a leave", [leaver],
                      r"seating|left|resign", seen=told)
    st2, again = leaver.api("POST", f"/v1/communities/{room}/leave", {})
    ctx.step(f"{tag}:left_again", proves="a repeated leave answers success too", status=st2)
    if st2 != 200:
        ctx.step.fail(f"{tag}:left_again_NOT", "a repeated leave was refused", [leaver], r"leave|left",
                      answer=str(again)[:200])
    return body if isinstance(body, dict) else {}


def _gone(ctx: Ctx, tag: str, leaver: Optional[Node], leaver_key: Optional[str], others: List[Node], room: str,
          want: int, wait: float, before: Optional[int]) -> None:
    """(3) and (4): every other member reads one member fewer and the
    leaver's key off its roster; the next message is under a NEW epoch, and
    the leaver's node never takes it in.

    `before` is the writer's (`others[0]`) epoch read BEFORE the leave
    (`_epoch_before`). After the leave the writer's epoch reads null: the
    resignation closed every key held for the room and the next write mints
    (round 3: the check read its "before" after the leave, so it was always
    null). The writer's epoch is per minter, so `before` is null only when
    the writer never wrote in the room; any minted epoch then is new."""
    for n in others:
        t0 = time.monotonic()
        try:
            wait_for(f"{n.name} to read {want} members", lambda n=n: _count(n, room) == want or None, wait)
            ctx.step(f"{tag}:others_see_gone:{n.name}", proves="the other member reads the leaver gone",
                     secs=round(time.monotonic() - t0, 1))
        except MeshError:
            ctx.step.fail(f"{tag}:others_see_gone_NOT:{n.name}", "the other member never read the leaver gone",
                          [n], r"resign|removal|carry|roster", seen=_count(n, room))
        if leaver_key and leaver_key in _members(n, room):
            ctx.step.fail(f"{tag}:key_off_roster_NOT:{n.name}", "the leaver's room key is still on this member's "
                          "roster", [n], r"resign|roster", key=leaver_key)
    if not others:
        return
    writer = others[0]
    closed = _epoch(writer, room)
    text = f"{writer.name} after the leave {os.urandom(3).hex()}"
    st, sent = writer.say(room, text)
    row = (sent or {}).get("attestation_id") if isinstance(sent, dict) else None
    after = _epoch(writer, room)
    turned = after is not None and (before is None or after > before)
    ctx.step(f"{tag}:keys_turned", proves="the next message after the leave is written under a new epoch",
             status=st, epoch_before_leave=before, epoch_after_leave_before_write=closed, epoch_after=after)
    if st != 200 or not turned:
        ctx.step.fail(f"{tag}:keys_turned_NOT", "after a member left, the room's next message must be under a new "
                      "epoch", [writer], r"removal|resign|closed|minted an epoch", status=st, before=before,
                      after=after)
    for n in others[1:]:
        try:
            wait_for(f"{n.name} to read the message after the leave",
                     lambda n=n: next((m for m in n.messages(room) if m.get("body") == text), None), wait)
        except MeshError:
            ctx.step.fail(f"{tag}:others_read_NOT:{n.name}", "a member who stayed never read the message after "
                          "the leave", [writer, n], r"grant|epoch|room")
    if leaver is None or not row:
        return
    # The leaver's node never takes the row in: it is not in the room's wrap
    # set, so the row is not served to it, and no key of the new epoch is
    # wrapped to it. Its route answers community.left whatever it holds, so
    # the node's own admission log is what shows it.
    time.sleep(min(QUIET_S, 10.0))
    taken = leaver.grep(rf"content row admitted.*row={row}")
    ctx.step(f"{tag}:leaver_never_takes_it", proves="the message after the leave never reaches the leaver's node",
             row=row, admitted_on_leaver=len(taken))
    if taken:
        ctx.step.fail(f"{tag}:leaver_never_takes_it_NOT", "the leaver's node took in a message written after it "
                      "left", [leaver], r"content row admitted|grant|epoch", row=row)


def _no_earlier_epoch(ctx: Ctx, tag: str, writer: Node, returner: Node, room: str, before: Optional[int],
                      since: str) -> None:
    """Round 4, CC 4.4.3.16: one who comes back is a NEW member (a new room
    key), granted the current epoch only, "and no earlier epoch's". The writer
    never grants the epoch that rotated out at the leave (`before`) after the
    return (its log, from `since`); and the returner reads what is written
    after the return.

    What the Constitution does NOT forbid: a message written while the person
    was away, under the epoch that is still current when they come back, is
    readable to them ("content sealed earlier in the epoch the member joins
    is readable"). No step asserts on it either way."""
    text = f"{writer.name} after the return {os.urandom(3).hex()}"
    st, _ = writer.say(room, text)
    try:
        wait_for(f"{returner.name} to read the message after the return",
                 lambda: next((m for m in returner.messages(room) if m.get("body") == text), None), ctx.args.arrive_wait)
        ctx.step(f"{tag}:reads_after_return", proves="the person who came back reads what is written after the return")
    except MeshError:
        ctx.step.fail(f"{tag}:reads_after_return_NOT", "the person who came back never read a message written "
                      "after the return", [writer, returner], r"grant|epoch|minted", status=st)
    if before is None:
        return
    time.sleep(5)
    lines = [ln for ln in writer.grep(rf"granting a mint to keys it has not reached room={room} epoch={before} ")
             if ln[:27] > since and "forwarded=false" in ln]
    ctx.step(f"{tag}:no_earlier_epoch", proves="the writer never grants the epoch that rotated out at the leave to "
             "the person who came back (CC 4.4.3.16)", epoch=before, grants_after_return=len(lines))
    if lines:
        ctx.step.fail(f"{tag}:no_earlier_epoch_NOT", "an epoch rotated out at the leave was granted to the person "
                      "who came back", [writer], r"granting a mint|minted an epoch", lines=lines[-3:])


def _epoch_before(n: Node, room: str) -> Optional[int]:
    """The epoch `n` writes the room under, read before a leave."""
    return _epoch(n, room)


def _back(ctx: Ctx, tag: str, leaver: Node, inviter: Node, room: str, voicers: List[Node], want: int,
          old_key: Optional[str], pair: bool = False, devices: Optional[List[Node]] = None) -> None:
    """(5): invited again, the leaver holds a NEW invitation and no room until
    they accept; once they accept, they are back under a new room key.

    `devices`: the person's other devices. The invitation is sealed to every
    device of the person, but the mailbox delivers a person's mail to ONE of
    their nodes (CIRISServer#982, a known red of the harness), so the device
    that holds it accepts it, as a person would on whichever device shows it."""
    wait = ctx.args.arrive_wait
    first = leaver
    holders = [leaver] + list(devices or [])
    if pair:
        st, body = inviter.api("POST", "/v1/chat", {"key_id": leaver.person})
        ok = st == 200 and isinstance(body, dict) and bool(body.get("invitation_id"))
    else:
        st, body = inviter.api("POST", f"/v1/communities/{room}/members", {"key_id": leaver.person})
        ok = st in (200, 201, 202)
    ctx.step(f"{tag}:invite_again", proves="the leaver can be invited again", status=st, body=str(body)[:200])
    if not ok:
        ctx.step.fail(f"{tag}:invite_again_NOT", "the invitation to the person who left did not leave", [inviter],
                      r"invit|binding|already|contact", answer=str(body)[:300])
        return
    try:
        leaver = wait_for(f"{'/'.join(n.name for n in holders)} to hold the new invitation",
                          lambda: next((n for n in holders if _invited(n, room)), None), wait)
    except MeshError:
        ctx.step.fail(f"{tag}:invited_again_NOT", "the leaver's inbox never held the new invitation",
                      [inviter, *holders], r"invit|held|deliver|envelope")
        return
    if leaver is not first:
        ctx.step(f"{tag}:held_on", device=leaver.name, note="the person's other device holds the invitation")
    listed = _lists(leaver, room)
    ctx.step(f"{tag}:no_auto_rejoin", proves="a new invitation is no rejoin: the room is not the leaver's until "
             "they accept", listed=listed)
    if listed:
        ctx.step.fail(f"{tag}:no_auto_rejoin_NOT", "the room came back to the leaver's list before any acceptance",
                      [leaver], r"rejoin|left|invit")
    st, body = leaver.api("POST", f"/v1/self/invites/{room}/accept", {})
    ctx.step(f"{tag}:accept_again", status=st, body=str(body)[:160])
    if st not in (200, 201, 202):
        ctx.step.fail(f"{tag}:accept_again_NOT", "the leaver could not accept the new invitation", [leaver],
                      r"invit|accept|rejoin")
        return
    deadline = time.monotonic() + wait
    while time.monotonic() < deadline:
        _voice_pending(voicers, room)
        if _count(inviter, room) == want and _lists(leaver, room):
            break
        time.sleep(2)
    back = _count(inviter, room) == want and _lists(leaver, room)
    new_key = _row(leaver, room).get("my_key_id")
    ctx.step(f"{tag}:back", proves="once they accept, the person is back in the room under a new room key",
             back=back, new_key_differs=bool(new_key) and new_key != old_key)
    if not back or (old_key and new_key == old_key):
        ctx.step.fail(f"{tag}:back_NOT", "the person who accepted the new invitation is not back under a new key",
                      [inviter, leaver], r"widening|accept|seat|room key", count=_count(inviter, room),
                      listed=_lists(leaver, room), new_key=new_key, old_key=old_key)


def _found_and_invite(ctx: Ctx, tag: str, a: Node, b: Node, name: str) -> str:
    st, made = a.api("POST", "/v1/communities", {"name": name, "private": True})
    room = (made or {}).get("community_id") if isinstance(made, dict) else None
    ctx.step(f"{tag}:found", status=st, room=room)
    if not room:
        raise MeshError(f"{tag}: no room: {made}")
    st, body = a.api("POST", f"/v1/communities/{room}/members", {"key_id": b.person})
    ctx.step(f"{tag}:invite", status=st, body=str(body)[:160])
    if st not in (200, 201, 202):
        raise MeshError(f"{tag}: invite {st}: {body}")
    wait_for(f"{b.name} to hold the invitation", lambda: _invited(b, room), ctx.args.arrive_wait)
    return room


# ── stages ──────────────────────────────────────────────────────────────────


def stage_leave_room3(ctx: Ctx) -> None:
    """A member of a room of three leaves; the others' later messages do not
    reach them; invited again, they come back by accepting."""
    a, b, c = _people(ctx, 3)
    room = ctx.values.get("room3")
    if not room:
        raise MeshError("leave_room3 follows codes_room3")
    old = _row(b, room).get("my_key_id")
    before = _epoch_before(a, room)
    if _left(ctx, "room3_leave", b, room) is None:
        return
    _gone(ctx, "room3_leave", b, old, [a, c], room, 2, ctx.args.arrive_wait, before)
    since = _utc()
    _back(ctx, "room3_leave", b, a, room, [a, c], 3, old)
    _no_earlier_epoch(ctx, "room3_leave", a, b, room, before, since)


def stage_leave_pair(ctx: Ctx) -> None:
    """One side of a chat of two leaves; opening the chat again invites them
    anew."""
    a, b = _people(ctx, 2)
    room = ctx.values.get("room")
    if not room:
        raise MeshError("leave_pair follows codes_chat")
    old = _row(b, room).get("my_key_id")
    before = _epoch_before(a, room)
    if _left(ctx, "pair_leave", b, room) is None:
        return
    _gone(ctx, "pair_leave", b, old, [a], room, 1, ctx.args.arrive_wait, before)
    since = _utc()
    _back(ctx, "pair_leave", b, a, room, [a], 2, old, pair=True)
    _no_earlier_epoch(ctx, "pair_leave", a, b, room, before, since)


def stage_leave_decline(ctx: Ctx) -> None:
    """An invitation declined before it is accepted: gone from the inbox, no
    room. The same inviter asking again (a NEW proposal row) is NOT shown:
    the lead's ruling 2026-12-22, until block is served (CIRISServer#1035),
    because the app re-asks every 15 s and the person could not stop it."""
    a, b = _people(ctx, 2)
    room = _found_and_invite(ctx, "decline", a, b, "declined")
    st, body = b.api("POST", f"/v1/self/invites/{room}/decline", {})
    ctx.step("decline:declined", proves="the invitation is declined", status=st,
             state=(body or {}).get("state") if isinstance(body, dict) else None)
    if st != 200:
        ctx.step.fail("decline:declined_NOT", "the decline was refused", [b], r"declin|invit", answer=str(body)[:200])
        return
    held, listed = _invited(b, room) is not None, _lists(b, room)
    ctx.step("decline:gone", proves="a declined invitation leaves the inbox and gives no room", held=held, listed=listed)
    if held or listed:
        ctx.step.fail("decline:gone_NOT", "the declined invitation is still held, or the room is listed", [b],
                      r"declin|invit")
    time.sleep(QUIET_S)
    if _count(a, room) != 1:
        ctx.step.fail("decline:not_seated_NOT", "a declined invitation seated the person", [a, b], r"declin|widening")
    st, body = a.api("POST", f"/v1/communities/{room}/members", {"key_id": b.person})
    ctx.step("decline:asked_again", status=st, body=str(body)[:160])
    deadline = time.monotonic() + QUIET_S * 2
    shown = False
    while time.monotonic() < deadline and not shown:
        shown = _invited(b, room) is not None
        time.sleep(2)
    ctx.step("decline:not_shown_again", proves="the inviter a person declined is not shown again in that room "
             "(until block is served, CIRISServer#1035)", shown=shown)
    if shown:
        ctx.step.fail("decline:not_shown_again_NOT", "a declined inviter's new invitation came back", [b],
                      r"invit|held|declin")


def stage_leave_seating(ctx: Ctx) -> None:
    """The invitation accepted and the room left AT ONCE, while the seat is
    still being confirmed: never `community.seating`; the person ends not
    seated (never seated, or resigned when the seat concluded)."""
    a, b = _people(ctx, 2)
    room = _found_and_invite(ctx, "seating", a, b, "left while seating")
    st, body = b.api("POST", f"/v1/self/invites/{room}/accept", {})
    ctx.step("seating:accept", status=st)
    if st not in (200, 201, 202):
        raise MeshError(f"seating: accept {st}: {body}")
    if _left(ctx, "seating_leave", b, room) is None:
        return
    time.sleep(QUIET_S * 3)
    count = _count(a, room)
    ctx.step("seating:not_seated", proves="the person who left while seating is not a member on the inviter's "
             "node", count=count)
    if count != 1:
        ctx.step.fail("seating:not_seated_NOT", "the inviter's node seats the person who left while seating",
                      [a, b], r"widening|propos|resign|left", count=count)
    if _lists(b, room):
        ctx.step.fail("seating:came_back_NOT", "the room came back to the leaver's list", [b], r"left|seat")
    _back(ctx, "seating", b, a, room, [a], 2, None)


def stage_leave_others_offline(ctx: Ctx) -> None:
    """The only other member's node is down when the person leaves: the leave
    answers at once and the room is gone locally; the resignation reaches the
    other member when its node is back, and it reads the person gone."""
    a, b = _people(ctx, 2)
    room = ctx.values.get("room")
    if not room:
        raise MeshError("leave_others_offline follows codes_chat")
    old = _row(b, room).get("my_key_id")
    before = _epoch_before(a, room)
    a.stop()
    try:
        wait_for(f"{b.name} to lose its link to {a.name}", lambda: (not _linked_to(b, a)) or None, 60)
    except MeshError:
        pass
    ctx.step("offline:down", proves="the other member's node is stopped")
    left = _left(ctx, "offline_leave", b, room)
    a.start(health_timeout=ctx.args.ready_wait)
    a.login()
    ctx.step("offline:up", proves="the other member's node is back, with an owner session")
    if left is None:
        return
    try:
        wait_for(f"{a.name} to be linked to {b.name} again", lambda: _linked_to(a, b), ctx.args.arrive_wait)
    except MeshError:
        ctx.step.fail("offline:relinked_NOT", "the nodes never linked again after the restart", [a, b],
                      r"dial|link|contact")
        return
    _gone(ctx, "offline_leave", b, old, [a], room, 1, max(ctx.args.arrive_wait, 120), before)
    _back(ctx, "offline_leave", b, a, room, [a], 2, old, pair=True)


def stage_leave_device(ctx: Ctx) -> None:
    """The person's second device (joined by the add-device code) leaves the
    chat; the person's first device follows (the resignation is the voice's,
    both devices' keys speak for it); the other person reads them gone."""
    new, room = ctx.values.get("device_new"), ctx.values.get("room")
    if not new or not new.token or not room:
        raise MeshError("leave_device follows add_device, codes_chat and later_chat")
    owner = ctx.values["device_owner"]
    peer = next(p for p in ctx.mesh.people if p.token and p is not owner and p is not new)
    wait = max(ctx.args.arrive_wait, 90)
    old = _row(owner, room).get("my_key_id")
    before = _epoch_before(peer, room)
    if _left(ctx, "device_leave", new, room) is None:
        return
    try:
        wait_for(f"{owner.name}'s first device to follow the leave", lambda: (not _lists(owner, room)) or None, wait)
        ctx.step("device_leave:first_device_follows", proves="the person's other device no longer lists the room")
    except MeshError:
        ctx.step.fail("device_leave:first_device_follows_NOT", "the person's first device still lists the room "
                      "its second device left", [owner, new], r"resign|left|voice", status=_row(owner, room))
    _gone(ctx, "device_leave", new, old, [peer], room, 1, wait, before)
    _back(ctx, "device_leave", owner, peer, room, [peer], 2, old, pair=True, devices=[new])


def stage_leave_call(ctx: Ctx) -> None:
    """A member leaves a room while in its live call: the leave answers at
    once, and the call ends on the leaver's node."""
    a, b = _people(ctx, 2)
    room = ctx.values.get("room")
    if not room:
        raise MeshError("leave_call follows codes_chat")
    st, joined = a.api("POST", f"/v1/chat/{room}/call", {"alert": "ring"})
    st2, bj = b.api("POST", f"/v1/chat/{room}/call", {})
    ctx.step("call_leave:in_call", status=[st, st2], same_call=(joined or {}).get("call_id") == (bj or {}).get("call_id")
             if isinstance(joined, dict) and isinstance(bj, dict) else None)
    if st != 200 or st2 != 200:
        ctx.step.fail("call_leave:in_call_NOT", "both members must be in the room's call first", [a, b], r"call")
    old = _row(b, room).get("my_key_id")
    before = _epoch_before(a, room)
    if _left(ctx, "call_leave", b, room) is None:
        return

    def out_of_call() -> Optional[bool]:
        stj, body = b.api("GET", "/v1/calls/joined")
        joined_rooms = (body or {}).get("joined") or [] if stj == 200 and isinstance(body, dict) else [room]
        return True if room not in joined_rooms else None
    try:
        wait_for(f"{b.name}'s call to end", out_of_call, 15, every=1)
        ctx.step("call_leave:call_ended", proves="the call in a room left ends on the leaver's node")
    except MeshError:
        ctx.step.fail("call_leave:call_ended_NOT", "the leaver's node is still in the room's call", [b], r"call|left")
    for n in (a,):
        n.api("DELETE", f"/v1/chat/{room}/call")
    _gone(ctx, "call_leave", b, old, [a], room, 1, ctx.args.arrive_wait, before)


def stage_leave_self_room(ctx: Ctx) -> None:
    """The person's own notes room (the room of one the node founds for
    notes and files): there is nobody to leave, so a leave answers success,
    `state: own_notes`, and changes nothing (the lead's ruling, 2026-12-22)."""
    a = _people(ctx, 1)[0]
    text = f"a note {os.urandom(3).hex()}"
    st, body = a.api("POST", "/v1/notes", {"body": text})
    room = (body or {}).get("community_id") if isinstance(body, dict) else None
    ctx.step("self_leave:note", status=st, room=room)
    if st not in (200, 201) or not room:
        ctx.step.fail("self_leave:note_NOT", "the first note was not written", [a], r"note|self|found")
        return
    st, body = a.api("POST", f"/v1/communities/{room}/leave", {})
    state = (body or {}).get("state") if isinstance(body, dict) else None
    ctx.step("self_leave:left", proves="a leave of the own notes room answers success and changes nothing",
             status=st, state=state)
    if st != 200 or state != "own_notes":
        ctx.step.fail("self_leave:left_NOT", "a leave of the own notes room must answer 200 own_notes", [a],
                      r"leave|self|note", answer=str(body)[:200])
    st, notes = a.api("GET", "/v1/notes")
    kept = st == 200 and text in str(notes)
    listed = _lists(a, room)
    ctx.step("self_leave:kept", proves="the notes and the room are still the person's", notes_kept=kept, listed=listed)
    if not kept or not listed:
        ctx.step.fail("self_leave:kept_NOT", "a leave hid the person's notes", [a], r"leave|self|note")


def _cut(ctx: Ctx, n: Node, hold: float) -> List[str]:
    """Cut EVERY wire of `n` (both its own dials and any dial to it) for
    `hold` seconds: TCP closed and refused, UDP (punched paths included)
    dropped (wire.WireLink.drop). The node's API still answers."""
    links = [w for ws in ctx.mesh.wires.values() for w in ws if n.name in (w.src, w.dst)]
    if not links:
        raise MeshError(f"{n.name} has no wire: leave_cut_off needs a wired topology (wired-pair-hidden)")
    for w in links:
        w.drop(hold=hold)
    return [w.name for w in links]


def stage_leave_cut_off(ctx: Ctx) -> None:
    """THE LEAVER'S NODE OFFLINE (the issue's case): every link of the
    leaver's node is cut while its API still answers. The leave answers at
    once and the room is gone from the leaver's own list; the other member
    does not see it while the links are down; when they return, the other
    member reads the leaver gone."""
    a, b = _people(ctx, 2)
    room = ctx.values.get("room")
    if not room:
        raise MeshError("leave_cut_off follows codes_chat")
    old = _row(b, room).get("my_key_id")
    before = _epoch_before(a, room)
    t0 = time.monotonic()
    names = _cut(ctx, b, CUT_S)
    ctx.step("cut_leave:cut", proves="every link of the leaver's node is cut; its API still answers", links=names,
             hold_s=CUT_S)
    if _left(ctx, "cut_leave", b, room) is None:
        return
    still = _count(a, room)
    ctx.step("cut_leave:not_told_while_cut", proves="while the leaver is cut off the other member still reads it "
             "(the cut holds)", count=still)
    if still != 2:
        ctx.step.fail("cut_leave:cut_held_NOT", "the other member read the leave while the leaver was cut off: "
                      "the cut did not hold", [a, b], r"resign|carry|wire", count=still)
    rest = CUT_S - (time.monotonic() - t0)
    if rest > 0:
        time.sleep(rest)
    ctx.step("cut_leave:links_back", proves="the wires accept connections again")
    _gone(ctx, "cut_leave", b, old, [a], room, 1, max(ctx.args.arrive_wait, 180), before)
    _back(ctx, "cut_leave", b, a, room, [a], 2, old, pair=True)


def stage_add_refusals(ctx: Ctx) -> None:
    """CIRISServer#1072: a person whose node holds a room they are not in is
    told 403 chat.not_a_member; adding a member already seated is 409
    community.already_member."""
    a, b = _people(ctx, 2)
    room = _found_and_invite(ctx, "refusals", a, b, "refusals")
    try:
        got = wait_for(f"{b.name} to answer chat.not_a_member for the room it is invited to",
                       lambda: (lambda t: t if t[1] == "chat.not_a_member" else None)(
                           _reason(b, "GET", f"/v1/chat/{room}/messages")), 30)
        ctx.step("refusals:not_a_member", proves="a read in a room the caller is not in answers 403 "
                 "chat.not_a_member", seen=list(got))
        if got[0] != 403:
            ctx.step.fail("refusals:not_a_member_status_NOT", "chat.not_a_member must be 403", [b], r"not_a_member",
                          seen=list(got))
    except MeshError:
        ctx.step.fail("refusals:not_a_member_NOT", "the invitee's read of the room did not answer chat.not_a_member",
                      [b], r"not_a_member|not_found", seen=list(_reason(b, "GET", f"/v1/chat/{room}/messages")))
    st, body = b.api("POST", f"/v1/self/invites/{room}/accept", {})
    if st not in (200, 201, 202):
        raise MeshError(f"refusals: accept {st}: {body}")

    def known() -> Optional[bool]:
        b.api("GET", "/v1/self/invites")
        row = _row(a, room)
        return True if any(isinstance(m, dict) and m.get("person") == b.person for m in row.get("members") or []) else None
    try:
        wait_for(f"{a.name} to name {b.name} in the room", known, ctx.args.arrive_wait)
    except MeshError:
        ctx.step.fail("refusals:seated_NOT", "the inviter never named the invitee behind a seated key", [a, b],
                      r"binding|seat|widening")
        return
    got = _reason(a, "POST", f"/v1/communities/{room}/members", {"key_id": b.person})
    ctx.step("refusals:already_member", proves="adding a member already in the room answers 409 "
             "community.already_member", seen=list(got))
    if got != (409, "community.already_member"):
        ctx.step.fail("refusals:already_member_NOT", "a second add of a seated member must answer 409 "
                      "community.already_member", [a], r"already|invit", seen=list(got))


STAGES = {
    "leave_room3": stage_leave_room3,
    "leave_pair": stage_leave_pair,
    "leave_decline": stage_leave_decline,
    "leave_seating": stage_leave_seating,
    "leave_others_offline": stage_leave_others_offline,
    "leave_device": stage_leave_device,
    "leave_call": stage_leave_call,
    "leave_self_room": stage_leave_self_room,
    "leave_cut_off": stage_leave_cut_off,
    "add_refusals": stage_add_refusals,
}

_PAIR = ["boot", "claim", "codes", "codes_chat"]

SCENARIOS = {
    "leave_room3": ("trio-codes-only", ["boot", "claim", "codes", "codes_room3", "leave_room3"]),
    "leave_pair": ("pair-codes-only", _PAIR + ["leave_pair"]),
    "leave_decline": ("pair-codes-only", ["boot", "claim", "codes", "leave_decline"]),
    "leave_seating": ("pair-codes-only", ["boot", "claim", "codes", "leave_seating"]),
    "leave_others_offline": ("pair-codes-only", _PAIR + ["leave_others_offline"]),
    "leave_device": ("pair-plus-device", ["boot", "claim", "codes", "add_device", "codes_chat", "later_chat",
                                          "leave_device"]),
    "leave_call": ("pair-codes-only", _PAIR + ["leave_call"]),
    "leave_self_room": ("pair-codes-only", ["boot", "claim", "leave_self_room"]),
    # The leaver cut off: every node hidden and every link a wire
    # (`wired-pair-hidden`, ext/wire_scenarios.py), so the harness can cut all
    # of the leaver's links while its API answers.
    "leave_cut_off": ("wired-pair-hidden", ["boot", "claim", "contact_request", "codes_chat", "leave_cut_off"]),
    "add_refusals": ("pair-codes-only", ["boot", "claim", "codes", "add_refusals"]),
    # Every state, one after another on one mesh each (room:leave_always is
    # earned when all of these pass).
}

PLANS = {
    "leave_room3": "room of three by codes; B leaves: 200 at once, gone from B's list, community.left; A and C read "
                   "two members and B's key off the roster; A's next message is under a new epoch; A invites B "
                   "again: a new invitation, no room until B accepts; B is back under a new key",
    "leave_pair": "pair chat by codes; B leaves; A reads one member and turns the keys; A opens the chat again: B "
                  "holds a new invitation and comes back by accepting",
    "leave_decline": "A invites B; B declines: gone from the inbox, no room; A asks again: not shown (until block, "
                     "CIRISServer#1035)",
    "leave_seating": "A invites B; B accepts and leaves at once while the seat is confirmed: 200, never "
                     "community.seating; A ends with B not seated; invited again, B comes back",
    "leave_others_offline": "pair chat; A's node is stopped; B leaves (200 at once, gone locally); A's node comes "
                            "back and reads B gone; A invites B again",
    "leave_device": "the person's second device (add-device code) leaves the chat; the first device follows; the "
                    "other person reads them gone and invites them back",
    "leave_call": "pair chat in a live call; B leaves the room: the call ends on B's node; A reads B gone",
    "leave_self_room": "a leave of the person's own notes room answers 200 own_notes and changes nothing",
    "leave_cut_off": "pair chat on wires; every link of B's node is cut; B leaves (200 at once, gone locally) while "
                     "A still reads two; the links return and A reads B gone; A invites B again",
    "add_refusals": "CIRISServer#1072: an invitee's read of the room answers 403 chat.not_a_member; a second add "
                    "of a seated member answers 409 community.already_member",
}
