"""A person withdraws their own message, from either of their devices.

`withdraw_devices` (two people, one of them with a later device): in one
chat, three messages are written and withdrawn:

- written on the first device, withdrawn on the later one;
- written on the later device, withdrawn on the first one;
- written and withdrawn on the later device.

Each withdrawal must be read as one on all three nodes: the person's two
devices and the other person's. A fourth message, withdrawn by nobody, must
stay live everywhere.
"""
from __future__ import annotations

import os
from typing import Any, Dict, List, Optional, Tuple

from ..mesh import MeshError, Node, wait_for
from ..scenarios import Ctx

PATTERNS = r"withdraw|retract|not_the_author|message_not_found"


def _find(n: Node, room: str, row: str) -> Optional[Dict[str, Any]]:
    return next((m for m in n.messages(room) if m.get("attestation_id") == row), None)


def _seen(n: Node, room: str, text: str) -> Optional[str]:
    m = next((m for m in n.messages(room) if m.get("body") == text), None)
    return m.get("attestation_id") if m else None


def stage_withdraw_devices(ctx: Ctx) -> None:
    new, owner, room = ctx.values.get("device_new"), ctx.values.get("device_owner"), ctx.values.get("room")
    if not (new and owner and room):
        raise MeshError("withdraw_devices follows add_device and a chat both devices read")
    peer = next(p for p in ctx.mesh.people if p.token and p is not owner and p is not new)
    nodes: List[Node] = [owner, new, peer]
    wait = max(ctx.args.arrive_wait, 90)

    def write(src: Node, label: str) -> Optional[str]:
        text = f"{label} {os.urandom(3).hex()}"
        st, body = src.say(room, text, seating_wait=wait)
        ids: Dict[str, str] = {}
        for n in nodes:
            try:
                ids[n.name] = wait_for(f"{n.name} to read {label}", lambda n=n: _seen(n, room, text), wait, every=2)
            except MeshError:
                ctx.step.fail(f"withdraw:{label}:written_NOT:{n.name}", f"{n.name} never read the message written on "
                              f"{src.name}", [src, n], PATTERNS, status=st, answer=str(body)[:200])
                return None
        if len(set(ids.values())) != 1:
            ctx.step.fail(f"withdraw:{label}:one_row_NOT", "the nodes name one message by different rows", nodes, PATTERNS, ids=ids)
            return None
        return ids[src.name]

    kept = write(owner, "kept")
    for label, src, by in (("first_then_later", owner, new), ("later_then_first", new, owner), ("later_then_later", new, new)):
        row = write(src, label)
        if row is None:
            continue
        st, body = by.api("POST", f"/v1/chat/{room}/messages/{row}/withdraw", {})
        ctx.step(f"withdraw:{label}", written_on=src.name, withdrawn_on=by.name, status=st, answer=str(body)[:200])
        if st != 200:
            ctx.step.fail(f"withdraw:{label}:accepted_NOT", "the person's device refused to withdraw the person's own "
                          "message", [by], PATTERNS, status=st, answer=str(body)[:300])
            continue
        for n in nodes:
            def gone(n: Node = n) -> Optional[Tuple[str]]:
                m = _find(n, room, row)
                return ("absent" if m is None else str(m.get("status")),) if m is None or m.get("status") != "live" else None
            try:
                got = wait_for(f"{n.name} to read the withdrawal", gone, wait, every=2)
                ctx.step(f"withdraw:{label}:read:{n.name}", reads=got[0], proves="the withdrawal counts on this node")
            except MeshError:
                ctx.step.fail(f"withdraw:{label}:read_NOT:{n.name}", f"{n.name} still shows a message withdrawn on "
                              f"{by.name}", [by, n], PATTERNS)
    if kept:
        left = {n.name: (_find(n, room, kept) or {}).get("status") for n in nodes}
        ctx.step("withdraw:kept", proves="a message nobody withdrew stays", statuses=left)
        if set(left.values()) != {"live"}:
            ctx.step.fail("withdraw:kept_NOT", "a message nobody withdrew is no longer shown", nodes, PATTERNS, statuses=left)


STAGES = {"withdraw_devices": stage_withdraw_devices}
SCENARIOS: Dict[str, Tuple[str, List[str]]] = {
    "withdraw_devices": ("pair-plus-device", ["boot", "claim", "codes", "add_device", "codes_chat", "later_chat",
                                              "withdraw_devices"]),
}
PLANS = {"withdraw_devices": "a person's message, written on one of their devices and withdrawn on the other, both "
                             "ways, reads withdrawn on all three nodes"}
