"""Room moderation, step 2 (CIRISServer#911, tracker CIRISServer#1035): a
moderator's flag, a flag by a member with no duty, a member's reveal.

`flags` runs in the room the stages before it made: the room of three
(`codes_room3`) when there is one, else the pair chat (`codes_chat`). The
room's founder (the first person) holds `moderate` from the founding; the
second person holds no duty.

1. The founder writes a message and flags it (`POST /v1/chat/{room}/items/
   {item}/flag`, class `infohazard`). Every member's node must read the flag
   as a moderator's (`GET …/items/{item}/moderation`: `by_moderator`).
2. The second person writes a message and flags it, class `reported`. Every
   member's node must read that flag as NO moderator's: it holds nothing.
3. The hold: where a node names `room:moderation` in `features` of
   `GET /v1/federation/conformance`, the other members' reads of the
   founder's flagged message must answer it held (`moderation.withheld`,
   no body, `unopened_reason: withheld_by_moderation`) and the second
   person's flagged message not held; the second person's reveal shows it
   to them and to nobody else, taking it back (`…/hide`) holds it again,
   and the founder's clear releases it for all.
   A node that does not name the word does not hold items yet (persist
   v63.3.0 has no reading of a moderator's withhold for one reader): the
   hold is skipped there, by name, never passed.

    ciris-harness server flags2 --scenarios harness/scenarios_077
    ciris-harness server flags3 --scenarios harness/scenarios_077
"""
from __future__ import annotations

import os
from typing import Any, Dict, List, Optional, Tuple

from ciris_harness.server.mesh import MeshError, Node, wait_for
from ciris_harness.server.scenarios import Ctx, _people, _reads

FEATURE = "room:moderation"
PATTERNS = r"moderation|content_class|view_consent|flag|withdraw"


def _flags(n: Node, room: str, item: str) -> Optional[List[Dict[str, Any]]]:
    st, body = n.api("GET", f"/v1/chat/{room}/items/{item}/moderation")
    if st != 200 or not isinstance(body, dict):
        return None
    return body.get("flags") or []


def _flag_on(n: Node, room: str, item: str, flag: str) -> Optional[Dict[str, Any]]:
    return next((f for f in (_flags(n, room, item) or []) if f.get("flag_attestation_id") == flag), None)


def _serves_hold(n: Node) -> bool:
    st, body = n.api("GET", "/v1/federation/conformance")
    if st != 200 or not isinstance(body, dict):
        return False
    feats = body.get("features") or (body.get("data") or {}).get("features") or []
    return FEATURE in feats


def _message(n: Node, room: str, item: str) -> Optional[Dict[str, Any]]:
    return next((m for m in n.messages(room) if m.get("attestation_id") == item), None)


def _held(m: Optional[Dict[str, Any]]) -> Optional[bool]:
    """The app's reading of a held item (CIRISClient `RoomModeration`):
    `moderation.withheld`, no body, `unopened_reason: withheld_by_moderation`.
    None when the message is not read at all."""
    if m is None:
        return None
    mod = m.get("moderation") or {}
    return bool(mod.get("withheld")) and not m.get("body") and m.get("unopened_reason") == "withheld_by_moderation"


def _write_and_flag(ctx: Ctx, tag: str, src: Node, nodes: List[Node], room: str, cls: str,
                    wait: float) -> Optional[Tuple[str, str]]:
    text = f"{tag} {src.name} {os.urandom(3).hex()}"
    st, body = src.say(room, text, seating_wait=wait)
    item = (body or {}).get("attestation_id") if isinstance(body, dict) else None
    if st >= 300 or not item:
        ctx.step.fail(f"flags:{tag}:write_NOT", "the message to flag was not written", [src], PATTERNS,
                      status=st, answer=str(body)[:200])
        return None
    for n in nodes:
        try:
            wait_for(f"{n.name} to read the message", lambda n=n: _reads(n, room, text), wait)
        except MeshError:
            ctx.step.fail(f"flags:{tag}:arrive_NOT:{n.name}", "the message never opened on this member's node",
                          [src, n], r"room|deliver|decrypt|unopened|chat")
            return None
    st, body = src.api("POST", f"/v1/chat/{room}/items/{item}/flag", {"class": cls})
    written = (body or {}).get("written") if isinstance(body, dict) else None
    ctx.step(f"flags:{tag}:flag", proves=f"{src.name} flags a message ({cls})", status=st,
             answer=str(body)[:240])
    if st != 200 or not written:
        ctx.step.fail(f"flags:{tag}:flag_NOT", "the node refused the flag", [src], PATTERNS, status=st,
                      answer=str(body)[:300])
        return None
    return item, written[0]


def _read_as(ctx: Ctx, tag: str, nodes: List[Node], room: str, item: str, flag: str, moderator: bool,
             wait: float) -> None:
    for n in nodes:
        try:
            f = wait_for(f"{n.name} to read the flag", lambda n=n: _flag_on(n, room, item, flag), wait)
        except MeshError:
            ctx.step.fail(f"flags:{tag}:held_NOT:{n.name}", "this member's node never held the flag", nodes,
                          PATTERNS, flags=_flags(n, room, item))
            continue
        ctx.step(f"flags:{tag}:read:{n.name}", proves="the flag's signer is read at the head the flag names",
                 by_moderator=f.get("by_moderator"))
        if bool(f.get("by_moderator")) != moderator:
            ctx.step.fail(f"flags:{tag}:by_moderator_NOT:{n.name}",
                          "a moderator's flag must count, a flag by a member with no duty must not", [n],
                          PATTERNS, by_moderator=f.get("by_moderator"), expected=moderator)


def stage_flags(ctx: Ctx) -> None:
    room = ctx.values.get("room3") or ctx.values.get("room")
    if not room:
        raise MeshError("flags follows codes_chat or codes_room3 (a room its members read)")
    nodes = _people(ctx, 3 if ctx.values.get("room3") else 2)
    founder, member = nodes[0], nodes[1]
    others = [n for n in nodes if n is not founder]
    wait = max(ctx.args.arrive_wait, 90)

    # 1. The founder (moderate at founding) flags.
    mod = _write_and_flag(ctx, "moderator", founder, nodes, room, "infohazard", wait)
    if mod:
        _read_as(ctx, "moderator", nodes, room, mod[0], mod[1], True, wait)

    # 2. A member with no duty flags.
    lay = _write_and_flag(ctx, "no_duty", member, nodes, room, "reported", wait)
    if lay:
        _read_as(ctx, "no_duty", nodes, room, lay[0], lay[1], False, wait)

    # 3. The hold on the read path, where the node serves it.
    if not (mod and lay):
        return
    if not all(_serves_hold(n) for n in nodes):
        ctx.step.skip("flags:hold", f"not every node names {FEATURE}: the read path holds nothing yet "
                      "(CIRISServer#1035, the reading of a moderator's withhold for one reader)")
        return
    item, lay_item = mod[0], lay[0]
    for n in others:
        try:
            wait_for(f"{n.name} to hold the flagged item", lambda n=n: _held(_message(n, room, item)), wait)
            ctx.step(f"flags:hold:{n.name}", proves="a member's read holds the moderator's flagged item")
        except MeshError:
            ctx.step.fail(f"flags:hold_NOT:{n.name}", "a member's read shows an item a moderator flagged",
                          [n], PATTERNS, message=str(_message(n, room, item))[:300])
        if _held(_message(n, room, lay_item)):
            ctx.step.fail(f"flags:no_duty_holds:{n.name}", "a flag by a member with no duty held an item", [n],
                          PATTERNS, message=str(_message(n, room, lay_item))[:300])
    # The member's own choice: shown to them, still held for the others.
    st, body = member.api("POST", f"/v1/chat/{room}/items/{item}/reveal", {})
    ctx.step("flags:reveal", proves=f"{member.name} chooses to see the held item", status=st,
             answer=str(body)[:200])
    try:
        wait_for(f"{member.name} to see the item", lambda: _held(_message(member, room, item)) is False, wait)
        ctx.step(f"flags:revealed:{member.name}", proves="the item is shown to the member who chose to see it")
    except MeshError:
        ctx.step.fail(f"flags:revealed_NOT:{member.name}", "the member chose to see the item and it stayed held",
                      [member], PATTERNS, message=str(_message(member, room, item))[:300])
    for n in others:
        if n is not member and not _held(_message(n, room, item)):
            ctx.step.fail(f"flags:reveal_spread:{n.name}", "one member's reveal showed the item to another",
                          [n], PATTERNS)
    # Taking the choice back withholds it again (CC 4.5.13).
    st, body = member.api("POST", f"/v1/chat/{room}/items/{item}/hide", {})
    ctx.step("flags:hide", proves=f"{member.name} takes back the choice to see it", status=st,
             answer=str(body)[:200])
    try:
        wait_for(f"{member.name} to hold the item again", lambda: _held(_message(member, room, item)), wait)
        ctx.step(f"flags:held_again:{member.name}", proves="a withdrawn consent withholds the item again")
    except MeshError:
        ctx.step.fail(f"flags:held_again_NOT:{member.name}", "the member took the choice back and the item "
                      "is still shown", [member], PATTERNS, message=str(_message(member, room, item))[:300])
    # The moderator's clear releases it for every member.
    st, body = founder.api("POST", f"/v1/chat/{room}/items/{item}/clear", {})
    ctx.step("flags:clear", proves="the moderator clears the flag", status=st, answer=str(body)[:200])
    for n in others:
        try:
            wait_for(f"{n.name} to show the item", lambda n=n: _held(_message(n, room, item)) is False, wait)
            ctx.step(f"flags:released:{n.name}", proves="a cleared flag holds nothing")
        except MeshError:
            ctx.step.fail(f"flags:released_NOT:{n.name}", "the flag was cleared and the item stayed held", [n],
                          PATTERNS, message=str(_message(n, room, item))[:300])


STAGES = {"flags": stage_flags}
SCENARIOS: Dict[str, Tuple[str, List[str]]] = {
    "flags2": ("pair-codes-only", ["boot", "claim", "codes", "codes_chat", "flags"]),
    "flags3": ("trio-codes-only", ["boot", "claim", "codes", "codes_room3", "flags"]),
}
PLANS = {"flags": "a moderator's flag counts on every member's node and a flag by a member with no duty does not; "
                  "where the node serves room:moderation, a member's read holds the flagged item until that "
                  "member chooses to see it, and a clear releases it"}
