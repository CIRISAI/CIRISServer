"""Adding a device when the first try did not go through (0.7.7, package devices).

Three shapes the field and CI saw, each ending with the built-in
`add_device` stage (the new device must end seated as the person's):

- `add_device_after_restart` (CIRISServer#996, first report): the new
  device's node is restarted a few seconds before it asks to join.
- `add_device_restart_mid_join` (CIRISServer#996): the new device asks, the
  owner's node holds the request, then the new device's node restarts before
  the owner decides; it asks again and the owner confirms the new request.
- `add_device_retry_after_deny` (CIRISServer#996, second report): the new
  device asks while the owner's add-a-device window is closed and is denied;
  the owner opens the window; the new device asks again and is confirmed.
  The same again after an owner's own deny (the retry may come on the very
  link the denied request came on: the owner's node must show it).
- `add_device_deny_after_second_join` (CIRISServer#1080): the new device
  asks; the request is held; the device cancels and asks again while the
  first is still held (the owner's node answers the second "busy"); the
  owner denies the request they were shown, by the link they were shown:
  200, never 404. Then the device asks once more and is confirmed.

- `add_device_rooms_mailbox_whole` (0.7.7 round 2): after the device joins,
  the owner founds rooms (`CIRIS_HARNESS_DEVICE_ROOMS`, default 5); the
  device takes its own key in each. On every node edge's counter
  `mesh_mail_recipients_truncated` (`GET /v1/federation/metrics`,
  `data.metrics_totals`) must stay 0: the mailbox kept every id the node
  answers for. A later device claims two ids per room (its own room key, for
  rings and call words, and the voice), so past 31 rooms it is cut until edge
  raises the bound; set the variable above 31 to see that.

Load with `ciris-harness server <name> --scenarios harness/scenarios_077`.
"""
from __future__ import annotations

import os
import time
from typing import Any, Dict, List, Optional, Tuple

from ciris_harness.server.mesh import MeshError, Node, wait_for
from ciris_harness.server.scenarios import Ctx, stage_add_device

# The field's gap between the restart and the join (CIRISServer#996).
RESTART_GAP_S = 4.0


def _owner_and_new(ctx: Ctx) -> Tuple[Node, Node]:
    owner = next(n for n in ctx.mesh.people if n.token)
    new = next(n for n in ctx.mesh.nodes.values() if not n.token)
    return owner, new


def _status(new: Node) -> Dict[str, Any]:
    st, s = new.api("GET", "/v1/setup/add-device", token=None)
    return s if st == 200 and isinstance(s, dict) else {"status": st, "body": s}


def _rows(owner: Node) -> List[Dict[str, Any]]:
    st, l = owner.api("GET", "/v1/self/add-device")
    return list((l or {}).get("requests", [])) if st == 200 and isinstance(l, dict) else []


def _held(owner: Node) -> Optional[Dict[str, Any]]:
    return next((r for r in _rows(owner) if r.get("state") == "held"), None)


def _code(ctx: Ctx, label: str, owner: Node) -> str:
    st, opened = owner.api("POST", "/v1/self/add-device", {})
    code = (opened or {}).get("code") if isinstance(opened, dict) else None
    ctx.step(f"{label}:open", proves="the owner opens add a device and is given the code", status=st, has_code=bool(code))
    if st != 200 or not code:
        ctx.step.fail(f"{label}:open_NOT", "the owner's window did not open", [owner], r"add.device")
        raise MeshError(f"no code: {opened}")
    return code


def _ask(ctx: Ctx, label: str, new: Node, code: str) -> None:
    st, asked = new.api("POST", "/v1/setup/add-device", {"code": code, "label": "harness phone",
                                                          "device_class": "phone"}, token=None)
    ctx.step(f"{label}:ask", proves="the new device asks to join by the code", status=st)
    if st != 202:
        ctx.step.fail(f"{label}:ask_NOT", "the new device's request was not taken", [new], r"add.device",
                      seen=str(asked)[:300])
        raise MeshError(f"join {st}: {asked}")


def _ended(new: Node, wait: float) -> Dict[str, Any]:
    def done() -> Optional[Dict[str, Any]]:
        s = _status(new)
        return s if s.get("state") not in (None, "dialling", "waiting_for_owner", "seating") else None
    return wait_for("the new device's join to end", done, wait, every=1)


def _wait_held(ctx: Ctx, label: str, owner: Node, new: Node, wait: float) -> Dict[str, Any]:
    try:
        return wait_for("the owner to hold the request", lambda: _held(owner), wait, every=1)
    except MeshError as e:
        ctx.step.fail(f"{label}:held_NOT", "the request never reached the owner's node", [owner, new],
                      r"add.device|pairing|link", error=str(e)[:300], new_state=_status(new))
        raise


# ── stages ─────────────────────────────────────────────────────────────────


def stage_device_restart(ctx: Ctx) -> None:
    """The new device's node restarts, and asks to join a few seconds later
    (the built-in `add_device` stage that follows asks)."""
    _, new = _owner_and_new(ctx)
    new.stop()
    secs = new.start(health_timeout=ctx.args.ready_wait)
    ctx.step("device_restart:up", proves="the new device's node is back on the same home before it joins", secs=secs,
             first_run=new.setup_status().get("is_first_run"))
    time.sleep(RESTART_GAP_S)


def stage_restart_mid_join(ctx: Ctx) -> None:
    """The new device asks; the owner's node holds it; the new device restarts
    before the owner decides. The built-in `add_device` stage that follows
    asks again: the owner's node must show that request and the confirm must
    seat the device (no state left from the first request may stop it)."""
    owner, new = _owner_and_new(ctx)
    wait = min(ctx.args.arrive_wait, 90)
    code = _code(ctx, "restart_mid_join", owner)
    _ask(ctx, "restart_mid_join", new, code)
    first = _wait_held(ctx, "restart_mid_join", owner, new, wait)
    ctx.step("restart_mid_join:held", proves="the first request is held on the owner's node", link=first.get("link"))
    new.stop()
    secs = new.start(health_timeout=ctx.args.ready_wait)
    ctx.step("restart_mid_join:up", proves="the new device restarted while its request was held", secs=secs,
             new_state=_status(new).get("state"))
    time.sleep(RESTART_GAP_S)


def stage_denied_while_closed(ctx: Ctx) -> None:
    """The new device asks while the owner's window is closed: the owner's
    node denies it by name, and the device ends `denied`."""
    owner, new = _owner_and_new(ctx)
    wait = min(ctx.args.arrive_wait, 90)
    code = _code(ctx, "denied_closed", owner)
    st, _ = owner.api("DELETE", "/v1/self/add-device")
    ctx.step("denied_closed:closed", proves="the owner closes add a device again", status=st)
    _ask(ctx, "denied_closed", new, code)
    end = _ended(new, wait)
    ok = end.get("state") == "denied" and end.get("reason_id") == "add_device.denied"
    ctx.step("denied_closed:denied", proves="a join to a closed window is denied by name", ok=ok,
             state=end.get("state"), reason_id=end.get("reason_id"), detail=end.get("detail"))
    if not ok:
        ctx.step.fail("denied_closed:denied_NOT", "the join to a closed window did not end denied", [owner, new],
                      r"add.device|pairing", seen=end)


def stage_denied_by_owner(ctx: Ctx) -> None:
    """The new device asks; the owner denies the held request. The retry that
    follows (the built-in `add_device` stage) may come on the same link: the
    owner's node must show it as a new held request, not as the denied one."""
    owner, new = _owner_and_new(ctx)
    wait = min(ctx.args.arrive_wait, 90)
    code = _code(ctx, "denied_owner", owner)
    _ask(ctx, "denied_owner", new, code)
    h = _wait_held(ctx, "denied_owner", owner, new, wait)
    st, d = owner.api("POST", f"/v1/self/add-device/{h['link']}/deny", {})
    ctx.step("denied_owner:deny", proves="the owner denies the held request", status=st, answer=str(d)[:160])
    if st != 200:
        ctx.step.fail("denied_owner:deny_NOT", "the owner's deny was refused", [owner], r"add.device|pairing",
                      answer=str(d)[:300])
        raise MeshError(f"deny {st}: {d}")
    end = _ended(new, wait)
    ctx.step("denied_owner:denied", proves="the new device ends denied", ok=end.get("state") == "denied",
             state=end.get("state"), reason_id=end.get("reason_id"))


def stage_deny_after_second_join(ctx: Ctx) -> None:
    """CIRISServer#1080: the owner's deny of the request they were shown
    answers 200 after the same device asked a second time."""
    owner, new = _owner_and_new(ctx)
    wait = min(ctx.args.arrive_wait, 90)
    code = _code(ctx, "second_join", owner)
    _ask(ctx, "second_join", new, code)
    first = _wait_held(ctx, "second_join", owner, new, wait)
    shown = first.get("link")
    ctx.step("second_join:held", proves="the first request is held and shown on a link", link=shown,
             digits=first.get("digits"))
    st, c = new.api("DELETE", "/v1/setup/add-device", token=None)
    ctx.step("second_join:cancel", proves="the new device cancels its own wait (the owner still holds the request)",
             status=st, state=(c or {}).get("state") if isinstance(c, dict) else None)
    _ask(ctx, "second_join:again", new, code)
    second = _ended(new, wait)
    ctx.step("second_join:second_answer", proves="the second request, while the first is held, is answered by name "
             "(one pending request per sending key)", state=second.get("state"), reason_id=second.get("reason_id"),
             detail=second.get("detail"))
    rows = _rows(owner)
    held_now = [r for r in rows if r.get("state") == "held"]
    ctx.step("second_join:one_held", proves="the owner still sees one held request", ok=len(held_now) == 1,
             links=[r.get("link") for r in held_now])
    st, d = owner.api("POST", f"/v1/self/add-device/{shown}/deny", {})
    ok = st == 200
    ctx.step("second_join:deny", proves="the deny by the link the owner was shown answers 200 (CIRISServer#1080)",
             ok=ok, status=st, answer=str(d)[:200])
    if not ok:
        ctx.step.fail("second_join:deny_NOT", "the owner could not deny the request they were shown",
                      [owner, new], r"add.device|pairing|moved|link", answer=str(d)[:300], rows=rows)
        return

    def denied_row() -> Optional[Dict[str, Any]]:
        return next((r for r in _rows(owner) if r.get("state") == "denied"), None)
    try:
        wait_for("the owner's row to read denied", denied_row, 30, every=1)
        ctx.step("second_join:denied", proves="the owner's list reads the request denied")
    except MeshError:
        ctx.step.fail("second_join:denied_NOT", "the owner's list never read the request denied", [owner],
                      r"add.device|pairing", rows=_rows(owner))


MAIL_CUT = "mesh_mail_recipients_truncated"


def _metric(n: Node, token: str) -> Optional[int]:
    st, m = n.api("GET", "/v1/federation/metrics", token=None)
    if st != 200 or not isinstance(m, dict):
        return None
    tot = (m.get("data") or {}).get("metrics_totals") or {}
    return int(tot.get(token, 0))


def stage_rooms_mailbox_whole(ctx: Ctx) -> None:
    """After `add_device`: the owner founds rooms, the joined device takes its
    key in each, and no node's mailbox cut the ids it answers for."""
    owner = ctx.values.get("device_owner")
    new = ctx.values.get("device_new")
    if owner is None or new is None:
        ctx.step.fail("mailbox_whole:no_device_NOT", "this stage follows add_device, which left no joined device", [])
        return
    want = int(os.environ.get("CIRIS_HARNESS_DEVICE_ROOMS", "5"))
    rooms: List[str] = []
    for i in range(want):
        st, made = owner.api("POST", "/v1/communities", {"name": f"mailbox {i}", "private": True})
        room = (made or {}).get("community_id") if isinstance(made, dict) else None
        if st not in (200, 201) or not room:
            ctx.step.fail("mailbox_whole:found_NOT", "a room was not founded", [owner], r"communit|room",
                          seen=str(made)[:300])
            return
        rooms.append(room)
    ctx.step("mailbox_whole:founded", proves="the owner founds rooms after the device joined", rooms=len(rooms))

    def held_on_new() -> Optional[int]:
        st, body = new.api("GET", "/v1/communities")
        items = body if isinstance(body, list) else ((body or {}).get("communities") or [] if isinstance(body, dict) else [])
        ids = {str(r.get("community_id")) for r in items if isinstance(r, dict)}
        n = sum(1 for r in rooms if r in ids)
        return n if n == len(rooms) else None
    try:
        wait_for("the joined device to hold every room", held_on_new, min(ctx.args.arrive_wait, 180), every=3)
        ctx.step("mailbox_whole:followed", proves="the joined device holds its own key in every room")
    except MeshError as e:
        # Recorded, not fatal: the counter below is the point of this stage.
        ctx.step("mailbox_whole:followed", ok=False, error=str(e)[:200])
    time.sleep(10)
    cut: Dict[str, Optional[int]] = {n.name: _metric(n, MAIL_CUT) for n in ctx.mesh.nodes.values()}
    ok = all(v == 0 for v in cut.values())
    ctx.step("mailbox_whole:not_cut", proves="no node's mailbox cut the ids it answers for (edge keeps 64)",
             ok=ok, cut=cut, rooms=len(rooms))
    if not ok:
        ctx.step.fail("mailbox_whole:not_cut_NOT", "a node's mailbox cut the ids it answers for (or its counter "
                      "did not read)", list(ctx.mesh.nodes.values()), r"mailbox keeps|answers for more keys", cut=cut)


STAGES = {
    "rooms_mailbox_whole": stage_rooms_mailbox_whole,
    "device_restart": stage_device_restart,
    "restart_mid_join": stage_restart_mid_join,
    "denied_while_closed": stage_denied_while_closed,
    "denied_by_owner": stage_denied_by_owner,
    "deny_after_second_join": stage_deny_after_second_join,
    # The built-in stage, named here so each scenario below reads whole.
    "add_device": stage_add_device,
}

SCENARIOS = {
    "add_device_after_restart": ("new-device", ["boot", "claim", "device_restart", "add_device"]),
    "add_device_restart_mid_join": ("new-device", ["boot", "claim", "restart_mid_join", "add_device"]),
    "add_device_retry_after_deny": ("new-device", ["boot", "claim", "denied_while_closed", "add_device"]),
    "add_device_retry_after_owner_deny": ("new-device", ["boot", "claim", "denied_by_owner", "add_device"]),
    "add_device_deny_after_second_join": ("new-device", ["boot", "claim", "deny_after_second_join", "add_device"]),
    "add_device_rooms_mailbox_whole": ("new-device", ["boot", "claim", "add_device", "rooms_mailbox_whole"]),
}
