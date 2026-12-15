"""0.6 scenarios over the native mesh.

A scenario is a list of STAGES run in order on one mesh; each stage proves
one thing per step and records it with `Steps`. A stage raises `MeshError`
when a later stage could not stand on it (no claim, no room); a step that
fails but leaves the mesh usable is recorded with `Steps.fail` and the run
goes on, so one run reports every red, not only the first.

KNOWN RED. A step that exercises a filed, open product defect is declared
with `Steps.known_red(issue, …)`. By default it is NOT run, and is reported
`known_red` with its issue, so a run on today's tree is green. With
`--include-known-red` it runs like any other step: still red → the run
fails naming the issue; green → the step says `fixed`, and its mark should
come off (FSD/SERVER_0_6_HARNESS.md §4 lists them).
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from .mesh import Mesh, MeshError, Node, WebSocket, wait_for
from . import topology as topo

Record = Dict[str, Any]

# Set by `--include-known-red`.
INCLUDE_KNOWN_RED = False

# The known reds, by issue. A step names its issue from here, so the write-up,
# the run and the code agree on one list.
KNOWN_RED: Dict[str, str] = {
    "CIRISServer#920": "contacts by a bare fed ID: refused contacts.unknown_fed_id until persist 62.0.3's "
                       "person_directory and edge's person_rows fetch (the code paths are fixed, 844c0a74)",
    "CIRISServer#925": "a call never connects after a person's node restarts (the ring, answer and decline "
                       "arrive; the caller never lists the other attendee and no frame crosses)",
    "CIRISServer#926": "relay-only pair chat: with no direct link between the people, the invitation never "
                       "reaches the invitee through the canonical",
    "CIRISServer#921": "POST /v1/chat without an introduction answers invitation_id null: the invitee "
                       "is never invited",
    "CIRISServer#922": "a message with a body AND a file drops the body",
    "CIRISServer#982": "a person's invitation lists only on the device that received it; the person's other "
                       "devices list nothing",
}


def _utc(t: Optional[float] = None) -> str:
    return datetime.fromtimestamp(time.time() if t is None else t, timezone.utc).isoformat(
        timespec="milliseconds").replace("+00:00", "Z")


class Steps:
    """A timeline that EXPLAINS itself: each step says what it proves; a
    failed step says what it means and shows the log lines that decide it."""

    def __init__(self, plan: str) -> None:
        self.t0 = time.monotonic()
        self.log: List[Record] = []
        self.failures: List[Record] = []
        self.known_reds: List[Record] = []
        self.skipped: List[Record] = []
        print("── PLAN ──\n" + plan.strip() + "\n──", flush=True)

    def __call__(self, name: str, proves: str = "", **seen: Any) -> Record:
        rec = {"t": round(time.monotonic() - self.t0, 1), "at": _utc(), "step": name, **seen}
        if proves:
            rec["proves"] = proves
        self.log.append(rec)
        print(json.dumps(rec, default=str), flush=True)
        return rec

    def fail(self, name: str, means: str, nodes: List[Node], patterns: str, **seen: Any) -> None:
        """A step that did not happen: what that MEANS, and the node log
        lines that decide it."""
        evidence = {n.name: [line[-300:] for line in n.grep(patterns)[-8:]] for n in nodes}
        rec = self(name, verdict="FAIL", means=means, evidence=evidence, **seen)
        self.failures.append(rec)
        print(f"   ↳ {means}", flush=True)
        for n, lines in evidence.items():
            for line in lines:
                print(f"     {n}: {line}", flush=True)

    def skip(self, name: str, why: str) -> None:
        self.skipped.append(self(name, verdict="SKIPPED", why=why))

    def known_red(self, name: str, issue: str, probe: Callable[[], Tuple[bool, Any]],
                  nodes: List[Node], patterns: str = r"ERROR|WARN") -> Optional[bool]:
        """A step over a filed defect. Not run unless `--include-known-red`;
        then True = fixed (take the mark off), False = still red (a FAIL)."""
        if issue not in KNOWN_RED:
            raise MeshError(f"known_red {name}: {issue} is not in scenarios.KNOWN_RED")
        if not INCLUDE_KNOWN_RED:
            self.known_reds.append(self(name, verdict="KNOWN_RED", issue=issue, defect=KNOWN_RED[issue],
                                        ran=False))
            return None
        try:
            ok, seen = probe()
        except MeshError as e:
            ok, seen = False, str(e)[:400]
        if ok:
            self(name, verdict="FIXED", issue=issue, seen=seen,
                 note=f"{issue} no longer reproduces here: take the known_red mark off")
        else:
            self.fail(name, f"still red: {issue} — {KNOWN_RED[issue]}", nodes, patterns, issue=issue, seen=seen)
        return ok

    def verdict(self) -> str:
        return "FAIL" if self.failures else "PASS"


class Ctx:
    """What the stages share: the mesh, the args, the timeline, and the
    values one stage leaves for the next (the room, the people)."""

    def __init__(self, mesh: Mesh, args: Any, steps: Steps) -> None:
        self.mesh, self.args, self.step = mesh, args, steps
        self.values: Dict[str, Any] = {}

    def pair(self) -> Tuple[Node, Node]:
        people = [n for n in self.mesh.people if n.token]
        if len(people) < 2:
            raise MeshError("this stage needs two claimed people's nodes; the topology has "
                            f"{[n.name for n in self.mesh.people]}")
        return people[0], people[1]


# ── stages ──────────────────────────────────────────────────────────────────


def _directly_linked(ctx: Ctx, a: Node, b: Node) -> bool:
    """Does either person's node dial the other directly in this topology?"""
    specs = {n["id"]: n for n in ctx.values.get("topology", {}).get("nodes", [])}
    return b.name in (specs.get(a.name, {}).get("dial") or []) or a.name in (specs.get(b.name, {}).get("dial") or [])


def stage_boot(ctx: Ctx) -> None:
    """The topology, canonical(s) first; every other node bootstraps to them."""
    t = ctx.values["topology"]
    late = ctx.values.pop("arriving", False)
    for spec in topo.boot_order(t):
        if bool(spec.get("late")) != late:
            continue
        n = ctx.mesh.add(spec["id"], canonical=spec["canonical"], dial=spec.get("dial"),
                         fold=spec.get("fold", False), start=False, hidden=spec.get("hidden", False),
                         droppable=spec.get("droppable", False), wired=spec.get("wired", False))
        if spec["canonical"]:
            for kv in getattr(ctx.args, "seat_env", None) or []:
                k, _, v = kv.partition("=")
                n.env[k] = v
        if not spec["canonical"]:
            # A harness node bootstraps by address (no baked seats), so it is
            # told which keys carry and hold its sealed mail: the canonicals.
            keys = [c.node_code().get("key_id") for c in ctx.mesh.canonicals]
            n.env["CIRIS_MAIL_FORWARDERS"] = ",".join(k for k in keys if k)
        secs = n.start(health_timeout=ctx.args.ready_wait)
        ctx.step(f"boot:{n.name}", proves="the node serves /health and its mesh started (no port collision)",
                 canonical=n.canonical, bootstrap=n.dial or "none", secs=secs, fold=n.fold,
                 identity=n.identity())
        if n.fold:
            said = (n.grep(r"\[fold\] adapter=") or ["[fold] adapter=? (not logged)"])[-1]
            said = said[said.index("adapter="):]
            st, body = n.api("GET", "/v1/agent/status", token=None)
            ctx.step(f"fold:brain_proxy:{n.name}", proves="a brain prefix on the node's read API reaches the "
                     "adapter's upstream", status=st, body=str(body)[:160])
            if st != 200 or "harness-stub" not in json.dumps(body):
                ctx.step.fail(f"fold:brain_proxy_NOT:{n.name}", "the node did not proxy /v1/agent to the brain",
                              [n], r"proxy|adapter|brain")
            if said.startswith("adapter=agent"):
                ctx.step(f"fold:adapter:{n.name}", proves="the fold proxies the agent's own BrainAdapter",
                         adapter=said)
            else:
                ctx.step.skip(f"fold:agent_adapter:{n.name}", f"the node folds on a stub brain, not the agent's: {said}")


def stage_claim(ctx: Ctx) -> None:
    """Each node the topology claims: first-run before, an owner session after."""
    for spec in topo.boot_order(ctx.values["topology"]):
        n = ctx.mesh.nodes.get(spec["id"])
        if n is None or n.token:
            continue  # not arrived yet (a `late` node), or claimed by an earlier pass
        if not spec.get("claim", not spec["canonical"]):
            ctx.step(f"claim:{n.name}", note="left unclaimed by the topology",
                     first_run=n.setup_status().get("is_first_run"))
            continue
        before = n.setup_status().get("is_first_run")
        got = n.claim()
        after = n.setup_status().get("is_first_run")
        ctx.step(f"claim:{n.name}", proves="the console claim binds an owner: a session, and first-run ends",
                 first_run_before=before, first_run_after=after, person=n.person,
                 role=got.get("role"))
        if before is not True or after is not False or not n.person:
            ctx.step.fail(f"claim_NOT:{n.name}", "the claim must move the node out of first run and "
                          "name its owner (GET /v1/auth/me root:<key>)", [n], r"claim|setup|owner")


def stage_contact(ctx: Ctx) -> None:
    """Contacts by code (the node's V4 contact_code and the person's code) and
    by fed ID (known red on #920 until persist 62.0.3)."""
    a, b = ctx.pair()

    def own_code() -> Tuple[bool, Any]:
        st, body = a.api("GET", "/v1/self/contact-code")
        return st == 200 and bool((body or {}).get("code") or (body or {}).get("contact_code")), {"status": st, "body": body}

    def by_code() -> Tuple[bool, Any]:
        # `code` is the V1 claim handle; contacts take the V4 `contact_code` (#920).
        nc = b.node_code()
        code = nc.get("contact_code")
        st, body = a.api("POST", "/v1/contacts", {"code": code})
        listed = a.api("GET", "/v1/contacts")[1]
        # A node code names B's NODE (kind node), not B's person.
        node = nc.get("key_id") or b.node_key_id
        return st in (200, 201) and bool(node) and node in json.dumps(listed), {"status": st, "body": body}

    def by_fed_id() -> Tuple[bool, Any]:
        st, body = b.api("POST", "/v1/contacts", {"key_id": a.person})
        listed = b.api("GET", "/v1/contacts")[1]
        return st in (200, 201) and a.person in json.dumps(listed), {"status": st, "body": body}

    for name, proves, probe, nodes in (
        ("contact:own_code", "the person's V4 contact code is served after a claim", own_code, [a]),
        ("contact:by_code", "A adds B by B's node contact_code and lists B", by_code, [a, b]),
    ):
        try:
            ok, seen = probe()
        except MeshError as e:
            ok, seen = False, str(e)[:400]
        if ok:
            ctx.step(name, proves=proves, seen=seen)
        else:
            ctx.step.fail(name + "_NOT", f"{proves}: did not happen", nodes, r"contact|code|ERROR|WARN", seen=seen)
    ctx.step.known_red("contact:by_fed_id", "CIRISServer#920", by_fed_id, [a, b])


def _invited(n: Node, room: str) -> Optional[Any]:
    st, body = n.api("GET", "/v1/self/invites")
    return body if st == 200 and room in json.dumps(body) else None


def _reads(n: Node, room: str, text: str) -> Optional[Dict[str, Any]]:
    return next((m for m in n.messages(room) if m.get("body") == text), None)


def stage_chat(ctx: Ctx) -> None:
    """A pair room between two people, messages both directions."""
    a, b = ctx.pair()
    wait = ctx.args.arrive_wait

    def no_introduction() -> Tuple[bool, Any]:
        st, body = a.api("POST", "/v1/chat", {"key_id": b.person})
        return st in (200, 201) and bool((body or {}).get("invitation_id")), {"status": st, "body": body}

    ctx.step.known_red("chat:open_without_introduction", "CIRISServer#921", no_introduction, [a])

    rows = b.device_rows()
    st, chat = a.api("POST", "/v1/chat", {"key_id": b.person, "introduction": rows})
    room = (chat or {}).get("community_id") if isinstance(chat, dict) else None
    ctx.step("chat:open", proves="A opens a pair room with B's person, introduced by B's device rows",
             status=st, room=room, invitation_id=(chat or {}).get("invitation_id"))
    if not room or not chat.get("invitation_id"):
        ctx.step.fail("chat:open_NOT", "POST /v1/chat with an introduction must answer a room and an "
                      "invitation", [a], r"chat|invit|room")
        raise MeshError(f"no room: {chat}")
    ctx.values["room"] = room
    t0 = time.monotonic()
    try:
        wait_for(f"{b.name} to hold the invitation", lambda: _invited(b, room), wait)
    except MeshError:
        if not _directly_linked(ctx, a, b):
            # #926: relay-only, the invitation never crosses through the canonical.
            ctx.step.known_red("chat:invited_via_canonical", "CIRISServer#926", lambda: (_invited(b, room), {}), [a, b])
            raise MeshError("relay-only pair: the invitation did not cross (known red CIRISServer#926)")
        ctx.step.fail("chat:invite_NOT", "B's node never listed the invitation: the invitation did not "
                      "cross the mesh", [a, b], r"invit|welcome|room|mls|deliver")
        raise
    ctx.step("chat:invited", proves="the invitation crossed to B's node", secs=round(time.monotonic() - t0, 1))
    st, body = b.api("POST", f"/v1/self/invites/{room}/accept", {})
    ctx.step("chat:accept", status=st, body=str(body)[:200])
    if st not in (200, 201, 202):
        ctx.step.fail("chat:accept_NOT", "B could not accept", [b], r"invit|accept|room")
        raise MeshError(f"accept {st}: {body}")
    for src, dst in ((a, b), (b, a)):
        text = f"{src.name} to {dst.name} {os.urandom(3).hex()}"
        ctx.values.setdefault("texts", []).append(text)
        deliver(ctx, src, dst, room, text, wait)



def stage_names(ctx: Ctx) -> None:
    """DISPLAY NAMES (0.6.7): a name a person states on their own node is read
    on the other person's node from the first's signed row in the room they
    share; the reader's own label for a person, and for a room, wins on the
    reader's node and goes nowhere else."""
    a, b = ctx.pair()
    wait = ctx.args.arrive_wait
    room = ctx.values["room"]
    name = f"Ada {os.urandom(2).hex()} Lovelace"

    st, before = a.api("GET", "/v1/self/name")
    ctx.step("names:self_before", proves="the owner's own name is readable (null, or the label typed at setup)",
             status=st, body=before)
    if st != 200:
        ctx.step.fail("names:self_NOT", "GET /v1/self/name must answer the owner", [a], r"names")
        raise MeshError(f"self name {st}: {before}")

    st, long = a.api("PUT", "/v1/self/name", {"display_name": "x" * 65})
    refused = st == 400 and "names.not_a_name" in str(long)
    ctx.step("names:too_long_refused", proves="a name over 64 characters is refused by name", status=st, ok=refused)
    if not refused:
        ctx.step.fail("names:too_long_NOT", "a 65-character name must be refused names.not_a_name", [a], r"names")

    st, put = a.api("PUT", "/v1/self/name", {"display_name": f"  {name}  "})
    ok = st == 200 and (put or {}).get("display_name") == name and ((put or {}).get("rooms_written") or 0) >= 1
    ctx.step("names:state", proves="A states a name; it is trimmed and written into A's rooms", status=st, body=put)
    if not ok:
        ctx.step.fail("names:state_NOT", "PUT /v1/self/name must answer the trimmed name and write it into "
                      "the pair room", [a], r"names|content_row")
        raise MeshError(f"state name {st}: {put}")

    def contact_row(n: Node, person: str) -> Optional[Dict[str, Any]]:
        st, body = n.api("GET", "/v1/contacts")
        rows = (body or {}).get("contacts") or [] if st == 200 else []
        return next((r for r in rows if r.get("fed_id") == person), None)

    t0 = time.monotonic()
    try:
        row = wait_for(f"{b.name} to read {a.name}'s name",
                       lambda: (lambda r: r if r and r.get("given_name") == name else None)(contact_row(b, a.person)),
                       wait)
    except MeshError:
        ctx.step.fail("names:arrive_NOT", "B's contact row for A never carried A's name: the name row did not "
                      "cross, did not open, or its room key was not tied to A", [a, b], r"names|binding|content row",
                      row=contact_row(b, a.person))
        raise
    ctx.step("names:contact", proves="B's contact row names A as A named themselves",
             secs=round(time.monotonic() - t0, 1), display_name=row.get("display_name"), alias=row.get("alias"))
    if row.get("display_name") != name or row.get("alias") is not None:
        ctx.step.fail("names:contact_shape_NOT", "with no label of B's own, display_name is the given name and "
                      "alias is null", [b], r"names", row=row)

    st, r = b.api("GET", f"/v1/communities/{room}")
    member = next((m for m in (r or {}).get("members") or [] if m.get("person") == a.person), None)
    ok = st == 200 and (r or {}).get("display_name") == name and (member or {}).get("display_name") == name
    ctx.step("names:room", proves="B's two-person chat is named for A, and A's member entry carries the name",
             status=st, room_display_name=(r or {}).get("display_name"), member=member, ok=ok)
    if not ok:
        ctx.step.fail("names:room_NOT", "the pair room and A's member entry must carry A's name on B", [b], r"names")

    text = f"named {os.urandom(3).hex()}"
    deliver(ctx, a, b, room, text, wait, label=":named")
    got = _reads(b, room, text) or {}
    stray = [m for m in b.messages(room) if m.get("dimension") == "chat:name:v1"]
    ok = got.get("author_name") == name and not stray
    ctx.step("names:author", proves="a message from A reads with A's name on B, and a name row is not a message",
             author_name=got.get("author_name"), name_rows_listed=len(stray), ok=ok)
    if not ok:
        ctx.step.fail("names:author_NOT", "author_name must be A's name and no chat:name:v1 row may be listed "
                      "as a message", [b], r"names")

    st, lab = b.api("PUT", f"/v1/contacts/{a.person}/name", {"display_name": "Sis"})
    row = contact_row(b, a.person) or {}
    ok = (st == 200 and row.get("display_name") == "Sis" and row.get("alias") == "Sis"
          and row.get("given_name") == name)
    ctx.step("names:alias", proves="B's own label for A wins on B; A's own name is still beside it",
             status=st, body=lab, ok=ok)
    if not ok:
        ctx.step.fail("names:alias_NOT", "B's label must win as display_name with given_name kept", [b], r"names",
                      row=row)
    mine = contact_row(a, b.person) or {}
    ctx.step("names:alias_stays_local", proves="B's label for A is not on A's node",
             a_row_alias=mine.get("alias"), a_self=a.api("GET", "/v1/self/name")[1])

    st, lab = b.api("PUT", f"/v1/communities/{room}/name", {"display_name": "Family"})
    st2, r = b.api("GET", f"/v1/communities/{room}")
    ok = st == 200 and (r or {}).get("display_name") == "Family" and (r or {}).get("label") == "Family"
    ctx.step("names:room_label", proves="B's own label for the room wins on B", status=st, body=lab, ok=ok)
    if not ok:
        ctx.step.fail("names:room_label_NOT", "B's room label must be the room's display_name on B", [b], r"names")
    st, ar = a.api("GET", f"/v1/communities/{room}")
    if (ar or {}).get("label") is not None:
        ctx.step.fail("names:room_label_leaked", "B's label for the room must not appear on A", [a], r"names",
                      a_room=ar)

    for path in (f"/v1/contacts/{a.person}/name", f"/v1/communities/{room}/name"):
        b.api("PUT", path, {"display_name": None})
    row = contact_row(b, a.person) or {}
    st, r = b.api("GET", f"/v1/communities/{room}")
    ok = row.get("display_name") == name and row.get("alias") is None and (r or {}).get("display_name") == name
    ctx.step("names:cleared", proves="clearing B's labels shows A's own name again", ok=ok,
             contact=row.get("display_name"), room=(r or {}).get("display_name"))
    if not ok:
        ctx.step.fail("names:cleared_NOT", "a cleared label falls back to the person's own name", [b], r"names")

    st, hint = a.api("GET", "/v1/auth/owner-hint", token=None)
    first = ((hint or {}).get("owner_hint") or {}).get("first_name") if isinstance(hint, dict) else None
    ok = st == 200 and first == name.split()[0]
    ctx.step("names:owner_hint", proves="the sign-in hint names the owner by their own name's first word",
             status=st, first_name=first, ok=ok)
    if not ok:
        ctx.step.fail("names:owner_hint_NOT", "GET /v1/auth/owner-hint must answer the owner's name", [a],
                      r"names|owner", body=hint)

    renamed = f"Grace {os.urandom(2).hex()}"
    a.must("PUT", "/v1/self/name", {"display_name": renamed})
    try:
        wait_for(f"{b.name} to read the new name",
                 lambda: (lambda r: r if r and r.get("given_name") == renamed else None)(contact_row(b, a.person)),
                 wait)
        ctx.step("names:renamed", proves="a later name replaces the earlier one on the other node", display_name=renamed)
    except MeshError:
        ctx.step.fail("names:rename_NOT", "A's later name never replaced the earlier one on B", [a, b], r"names",
                      row=contact_row(b, a.person))
        raise


def deliver(ctx: Ctx, src: Node, dst: Node, room: str, text: str, wait: float, label: str = "") -> bool:
    """One message src → dst in `room`; a step either way."""
    t0 = time.monotonic()
    try:
        sent = wait_for(f"{src.name} to send", lambda: (lambda r: r if r[0] < 300 else None)(src.say(room, text)), 120)
    except MeshError as e:
        ctx.step.fail(f"chat:send_NOT:{src.name}{label}", "the sender's node refused the message", [src],
                      r"chat|room|send|message", error=str(e)[:300])
        return False
    try:
        got = wait_for(f"{dst.name} to read it", lambda: _reads(dst, room, text), wait)
    except MeshError:
        ctx.step.fail(f"chat:arrive_NOT:{src.name}->{dst.name}{label}", "the message never opened on the "
                      "receiver: it did not cross, or did not decrypt", [src, dst],
                      r"room|deliver|decrypt|mls|unopened|chat")
        return False
    ctx.step(f"chat:{src.name}->{dst.name}{label}", proves="a message crosses the mesh and opens on the other node",
             secs=round(time.monotonic() - t0, 1), attestation_id=(sent[1] or {}).get("attestation_id"),
             author=got.get("attesting_key_id"))
    return True


def stage_room_file(ctx: Ctx) -> None:
    """A room file on one node, then on another member's node."""
    a, b = ctx.pair()
    room = ctx.values["room"]
    data = os.urandom(20_000)
    digest = hashlib.sha256(data).hexdigest()
    st, up = a.api("POST", f"/v1/chat/{room}/files",
                   {"name": "harness.bin", "data_base64": base64.b64encode(data).decode()})
    fid = (up or {}).get("attestation_id") if isinstance(up, dict) else None
    ctx.step("file:upload", proves="a room file is written on the uploader's node", status=st,
             attestation_id=fid, size=(up or {}).get("size"), bytes_in_row=(up or {}).get("bytes_in_row"))
    if st != 201 or not fid:
        ctx.step.fail("file:upload_NOT", "POST /v1/chat/{room}/files must answer 201 with the row",
                      [a], r"file|blob|room")
        return
    st, back = a.api("GET", f"/v1/chat/{room}/files/{fid}")
    same = st == 200 and back.get("sha256") == digest and base64.b64decode(back.get("data_base64") or "") == data
    ctx.step("file:read_back", proves="the uploader reads the same bytes back", status=st, same=same)
    if not same:
        ctx.step.fail("file:read_back_NOT", "the bytes read back differ from those written", [a], r"file|blob")
    listed = a.api("GET", f"/v1/chat/{room}/files")[1]
    ctx.step("file:listed", listed=fid in json.dumps(listed))

    # A SMALL room file (its bytes ride in its row) opens on the other node.
    small = os.urandom(10_000)
    st, up2 = a.api("POST", f"/v1/chat/{room}/files",
                    {"name": "small.bin", "data_base64": base64.b64encode(small).decode()})
    sid = (up2 or {}).get("attestation_id") if isinstance(up2, dict) else None
    try:
        got = wait_for(f"{b.name} to read the small file", lambda: (lambda r: r if r[0] == 200 else None)(
            b.api("GET", f"/v1/chat/{room}/files/{sid}")), ctx.args.arrive_wait)
        same = base64.b64decode(got[1].get("data_base64") or "") == small
        ctx.step("file:small_across", proves="a room file of 10,000 bytes opens on another member's node",
                 same=same, size=got[1].get("size"), bytes_in_row=(up2 or {}).get("bytes_in_row"),
                 listed_on_reader=[f.get("bytes_in_row") for f in (b.api("GET", f"/v1/chat/{room}/files")[1] or {}).get("files", [])],
                 policy_max=b.api("GET", "/v1/media/policy")[1].get("files_cross_devices_max_bytes"))
        if not same:
            ctx.step.fail("file:small_across_NOT", "the bytes read on the other node differ", [a, b], r"file|blob")
    except MeshError as e:
        ctx.step.fail("file:small_across_NOT", "a small room file (bytes in its row) never opened on the other "
                      "member's node", [a, b], r"file|blob", error=str(e)[:300],
                      last=b.api("GET", f"/v1/chat/{room}/files/{sid}"))

    # A file sent IN a message (at most 48 KiB), with words: both arrive.
    inmsg = os.urandom(int(os.environ.get("HARNESS_INMSG_BYTES", "12000")))
    words = f"words with a file {os.urandom(3).hex()}"
    st, sent = a.api("POST", f"/v1/chat/{room}/messages", {"body": words, "file": {
        "name": "photo.bin", "mime": "application/octet-stream", "data_base64": base64.b64encode(inmsg).decode()}})
    mid = (sent or {}).get("attestation_id") if isinstance(sent, dict) else None
    try:
        m = wait_for(f"the message on {b.name}", lambda: next(
            (m for m in b.messages(room) if m.get("attestation_id") == mid and m.get("file")), None), ctx.args.arrive_wait)
        st, got = b.api("GET", f"/v1/chat/{room}/files/{m['file'].get('attestation_id')}")
        same = st == 200 and base64.b64decode(got.get("data_base64") or "") == inmsg
        ctx.step("file:in_message_across", proves="a file sent in a message, and its words, open on "
                 "another member's node", status=st, same=same, words=m.get("body") == words,
                 file={k: m["file"].get(k) for k in ("name", "mime", "size", "in_message")})
        if not (same and m.get("body") == words):
            ctx.step.fail("file:in_message_across_NOT", "the file in the message or its words did not arrive whole",
                          [a, b], r"file|chat", body=m.get("body"), status=st)
    except MeshError as e:
        ctx.step.fail("file:in_message_across_NOT", "the message with a file never opened on the other node",
                      [a, b], r"file|chat", error=str(e)[:300], sent=str(sent)[:300])

    def pulled() -> Tuple[bool, Any]:
        got = wait_for(f"{b.name} to pull the file", lambda: (lambda r: r if r[0] == 200 else None)(
            b.api("GET", f"/v1/chat/{room}/files/{fid}")), ctx.args.arrive_wait)
        return got[1].get("sha256") == digest, {"status": got[0], "sha256": got[1].get("sha256")}

    try:
        ok, seen = pulled()
        ctx.step("file:pulled_across", proves="a room file of 20,000 bytes (its bytes in a blob, not its row) "
                 "opens on another member's node", same=ok, **seen)
        if not ok:
            ctx.step.fail("file:pulled_across_NOT", "the bytes pulled differ from those written", [a, b],
                          r"blob|file|bulk", seen=seen)
    except MeshError as e:
        ctx.step.fail("file:pulled_across_NOT", "a room file over 16 KiB never opened on the other member's node",
                      [a, b], r"blob|file|bulk", error=str(e)[:300])

    # A room file over 1 MiB: a chunked blob (edge 47.1.0's multi-piece pull).
    big = os.urandom(int(os.environ.get("HARNESS_BIG_FILE_BYTES", "3000000")))
    st, up3 = a.api("POST", f"/v1/chat/{room}/files",
                    {"name": "big.bin", "data_base64": base64.b64encode(big).decode()})
    bid = (up3 or {}).get("attestation_id") if isinstance(up3, dict) else None
    try:
        got = wait_for(f"{b.name} to pull the large file", lambda: (lambda r: r if r[0] == 200 else None)(
            b.api("GET", f"/v1/chat/{room}/files/{bid}")), ctx.args.arrive_wait)
        same = got[1].get("sha256") == hashlib.sha256(big).hexdigest()
        ctx.step("file:large_across", proves=f"a room file of {len(big):,} bytes opens on another member's node",
                 upload_status=st, size=(up3 or {}).get("size"), same=same)
        if not same:
            ctx.step.fail("file:large_across_NOT", "the large file's bytes differ on the other node", [a, b],
                          r"blob|file|bulk")
    except MeshError as e:
        ctx.step.fail("file:large_across_NOT", "a room file over 1 MiB never opened on the other member's node",
                      [a, b], r"blob|file|bulk", error=str(e)[:300], upload_status=st, upload=str(up3)[:300])

    def body_and_file() -> Tuple[bool, Any]:
        text = f"body with a file {os.urandom(3).hex()}"
        st, sent = a.api("POST", f"/v1/chat/{room}/messages", {"body": text, "file": {
            "name": "note.txt", "mime": "text/plain", "data_base64": base64.b64encode(b"x" * 3000).decode()}})
        if st >= 300:
            return False, {"status": st, "body": sent}
        mine = wait_for("the message on the sender", lambda: next(
            (m for m in a.messages(room) if m.get("attestation_id") == (sent or {}).get("attestation_id")), None), 30)
        return mine.get("body") == text, {"body": mine.get("body"), "file": bool(mine.get("file"))}

    ok, seen = body_and_file()
    ctx.step("file:body_and_file", proves="a message with words and a file keeps both (CIRISServer#922)", ok=ok, seen=seen)
    if not ok:
        ctx.step.fail("file:body_and_file_NOT", "a message with a body AND a file dropped the body", [a], r"file|chat")


def _events(ws: WebSocket, want: Callable[[Dict[str, Any]], bool], timeout: float) -> Tuple[Optional[Dict[str, Any]], List[Any]]:
    """Read text events from a call socket until `want` matches."""
    seen: List[Any] = []
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        got = ws.recv(timeout=max(0.5, deadline - time.monotonic()))
        if got is None:
            break
        op, data = got
        if op != 0x1:
            seen.append({"binary": len(data)})
            continue
        try:
            ev = json.loads(data)
        except Exception:  # noqa: BLE001
            continue
        seen.append(ev.get("type") or ev)
        if want(ev):
            return ev, seen
    return None, seen


def _ringing(n: Node, room: str) -> Optional[Any]:
    st, body = n.api("GET", "/v1/calls/ringing")
    return body if st == 200 and room in json.dumps(body) else None


def stage_call(ctx: Ctx, label: str = "") -> None:
    """A rings B; B answers (both in the call, a frame crosses); then A
    rings again and B declines busy, and A hears the decline."""
    a, b = ctx.pair()
    room = ctx.values["room"]
    wait = ctx.args.arrive_wait
    st, joined = a.api("POST", f"/v1/chat/{room}/call", {"alert": "ring", "video": True})
    ctx.step(f"call:open{label}", proves="A opens a call that rings the room", status=st,
             call_id=(joined or {}).get("call_id"), state=(joined or {}).get("state"))
    if st != 200:
        ctx.step.fail(f"call:open_NOT{label}", "POST /v1/chat/{room}/call must answer the join", [a], r"call")
        return
    call_id = joined.get("call_id")
    t0 = time.monotonic()
    try:
        ring = wait_for(f"{b.name} to hear the ring", lambda: _ringing(b, room), wait, every=1)
        by = next((r.get("by") or {} for r in (ring or {}).get("ringing", []) if r.get("room") == room
                   or room in json.dumps(r)), {})
        ctx.step(f"call:ringing{label}", proves="the ring crossed: B's node lists it on /v1/calls/ringing, "
                 "naming A's person", secs=round(time.monotonic() - t0, 1), by=by,
                 person_is_owner=by.get("person") == a.person)
        if not by.get("person"):
            ctx.step.fail(f"call:ring_names_person_NOT{label}", "the ring must name the caller's person "
                          "(by.person, as calls_two_node_v62 step 3)", [a, b], r"ring|call", by=by)
        rb = b.api("GET", "/v1/calls/joined")
        ringing = (rb[1] or {}).get("ringing") if isinstance(rb[1], dict) else None
        ctx.step(f"call:ringing_read{label}", proves="an unanswered ring is counted for a host deciding whether "
                 "to sleep (ciris_server.calls_ringing)", status=rb[0], ringing=ringing,
                 joined=str((rb[1] or {}).get("joined") if isinstance(rb[1], dict) else rb[1])[:120])
        if rb[0] != 200 or not isinstance(ringing, int) or ringing < 1:
            ctx.step.fail(f"call:ringing_read_NOT{label}", "a live incoming ring must be counted on /v1/calls/joined",
                          [b], r"ring|call")
    except MeshError:
        ctx.step.fail(f"call:ringing_NOT{label}", "B never heard A's ring", [a, b], r"ring|call")
    st, bj = b.api("POST", f"/v1/chat/{room}/call", {"video": True})
    ctx.step(f"call:answer{label}", proves="B answers by joining the same call", status=st,
             same_call=(bj or {}).get("call_id") == call_id)
    if st != 200 or (bj or {}).get("call_id") != call_id:
        ctx.step.fail(f"call:answer_NOT{label}", "B's join must land in A's call", [a, b], r"call|join")
    else:
        def both() -> Optional[Any]:
            s = a.api("GET", f"/v1/chat/{room}/call")[1]
            att = ((s or {}).get("joined") or {}).get("attendees") or []
            return s if len(att) >= 2 else None
        try:
            s = wait_for("A to see two attendees", both, wait, every=1)
            ctx.step(f"call:both_in{label}", proves="A's call state lists both attendees",
                     attendees=len(s["joined"]["attendees"]), legs=s["joined"].get("legs"),
                     state=s["joined"].get("state"))
        except MeshError:
            ctx.step.fail(f"call:both_in_NOT{label}", "A's call never listed B", [a, b], r"call|leg|join")
        jb = b.api("GET", "/v1/calls/joined")
        ctx.step(f"call:joined_read{label}", proves="GET /v1/calls/joined lists the room while B's call is up "
                 "(a host reads it before it sleeps)", status=jb[0], joined=str(jb[1])[:200])
        if jb[0] != 200 or room not in ((jb[1] or {}).get("joined") or []):
            ctx.step.fail(f"call:joined_read_NOT{label}", "a joined call must be listed on /v1/calls/joined",
                          [b], r"call|join")
        media(ctx, a, b, room, label)
    for n in (b, a):
        n.api("DELETE", f"/v1/chat/{room}/call")
    time.sleep(2)
    jb = b.api("GET", "/v1/calls/joined")
    if jb[0] != 200 or ((jb[1] or {}).get("joined") or []):
        ctx.step.fail(f"call:joined_after_leave_NOT{label}", "after leaving, /v1/calls/joined must be empty",
                      [b], r"call|join", status=jb[0], joined=str(jb[1])[:200])

    # The decline: A rings again with its frames socket open, B declines busy.
    st, again = a.api("POST", f"/v1/chat/{room}/call", {"alert": "ring"})
    if st != 200:
        ctx.step.fail(f"call:reopen_NOT{label}", "A could not ring a second time", [a], r"call", status=st)
        return
    ws = None
    try:
        ws = WebSocket(a.url, f"/v1/chat/{room}/call/frames", a.token)
    except Exception as e:  # noqa: BLE001
        ctx.step.fail(f"call:socket_NOT{label}", "A's frames socket did not open", [a], r"call|socket", error=str(e)[:300])
    try:
        wait_for(f"{b.name} to hear the second ring", lambda: _ringing(b, room), wait, every=1)
    except MeshError:
        ctx.step.fail(f"call:ringing2_NOT{label}", "B never heard the second ring", [a, b], r"ring|call")
    st, said = b.api("POST", f"/v1/chat/{room}/call/decline", {"reason": "busy"})
    ok = st == 200 and (said or {}).get("declined") is True and (said or {}).get("caller_told") is True
    ctx.step(f"call:decline{label}", proves="B declines busy: declined true, and the caller was told",
             status=st, answer=said)
    if not ok:
        ctx.step.fail(f"call:decline_NOT{label}", "the decline answer must say declined: true, caller_told: true",
                      [a, b], r"ring|decline|call")
    if ws is not None:
        ev, seen = _events(ws, lambda e: e.get("type") == "declined", wait)
        ctx.step(f"call:declined_heard{label}", proves="A's call socket carries the decline, naming B's person",
                 event=ev, names_person=bool(ev and ev.get("person") == b.person or (ev and ev.get("person"))),
                 seen=seen[-10:])
        if not ev or not ev.get("person"):
            ctx.step.fail(f"call:declined_heard_NOT{label}", "A never heard B's decline on its call socket",
                          [a, b], r"ring|decline|call")
        ws.close()
    a.api("DELETE", f"/v1/chat/{room}/call")


def media(ctx: Ctx, a: Node, b: Node, room: str, label: str) -> None:
    """One video frame A → B over the call sockets."""
    try:
        wa = WebSocket(a.url, f"/v1/chat/{room}/call/frames", a.token)
        wb = WebSocket(b.url, f"/v1/chat/{room}/call/frames", b.token)
    except Exception as e:  # noqa: BLE001
        ctx.step.fail(f"call:media_socket_NOT{label}", "a call frames socket did not open", [a, b], r"call|socket",
                      error=str(e)[:300])
        return
    payload = b"harness-" + os.urandom(2992)  # 3000 bytes, as calls_two_node_v62 step 5
    got: List[bytes] = []
    stop = threading.Event()

    def pump() -> None:
        while not stop.is_set() and not got:
            r = wb.recv(timeout=1)
            if r and r[0] == 0x2 and payload in r[1]:
                got.append(r[1])

    th = threading.Thread(target=pump, daemon=True)
    th.start()
    deadline = time.monotonic() + ctx.args.arrive_wait
    sent = 0
    a_events: Dict[str, int] = {}
    while time.monotonic() < deadline and not got:
        wa.send(0x2, bytes([1, 0x01, 0, 0, 0]) + payload)  # call_frames VERSION 1, codec 0x01 (video), base layer
        sent += 1
        r = wa.recv(timeout=0.5)
        if r and r[0] == 0x1:
            try:
                ev = json.loads(r[1])
                key = ev.get("type", "?") + (f":{ev.get('reason')}" if ev.get("reason") else "")
            except Exception:  # noqa: BLE001
                key = "unparsed"
            a_events[key] = a_events.get(key, 0) + 1
    stop.set()
    th.join(timeout=3)
    st = a.api("GET", f"/v1/chat/{room}/call")[1]
    ctx.step(f"call:media{label}", proves="a video frame A published opens on B's call socket",
             frames_sent=sent, received=bool(got), a_socket_events=a_events,
             a_legs=((st or {}).get("joined") or {}).get("legs"),
             a_reach=((st or {}).get("joined") or {}).get("reach"))
    if not got:
        ctx.step.fail(f"call:media_NOT{label}", "no frame from A reached B's socket", [a, b], r"call|frame|stream|leg")
    wa.close()
    wb.close()


def _people(ctx: Ctx, n: int) -> List[Node]:
    people = [x for x in ctx.mesh.people if x.token]
    if len(people) < n:
        raise MeshError(f"this stage needs {n} claimed people's nodes; the topology has "
                        f"{[x.name for x in ctx.mesh.people]}")
    return people[:n]


def stage_contact_request(ctx: Ctx) -> None:
    """ONE person adds the other by code; the other SEES the request, accepts it
    by its own `accept` call, and both rows read mutual (0.5.237's contact
    requests, FSD/MEMBERSHIP_INVITES.md §8; the agent's cross-NAT gate)."""
    a, b = ctx.pair()
    wait = ctx.args.arrive_wait
    for n in (a, b):
        n.node_code()
        if ctx.values.get("request_announce", True):
            st, body = n.api("POST", "/v1/federation/announce", {})
            ctx.step(f"request:announce:{n.name}", status=st)
    by_id = ctx.values.get("add_by") == "id"
    if by_id:
        # B's person key id and nothing else: A has never held a code for B.
        # B's announce package is public; A's node asks the canonical for it.
        t_add = time.monotonic()
        st, added = a.api("POST", "/v1/contacts", {"key_id": b.person}, timeout=40)
        asked = [line[line.index("contacts:"):][:420] for line in a.grep(r"looked the person up by their ID")[-1:]]
        ctx.step("request:add_by_id", proves="A adds B by B's ID alone: A's node asks the linked nodes (the canonical) "
                 "for B's announce package and finds B's node", status=st, secs=round(time.monotonic() - t_add, 1),
                 lookup=asked, identity=(added or {}).get("identity") if isinstance(added, dict) else None)
    else:
        st, body = b.api("GET", "/v1/self/contact-code")
        code = (body or {}).get("code") if isinstance(body, dict) else None
        st, added = a.api("POST", "/v1/contacts", {"key_id": code})
        ctx.step("request:add", proves="A adds B by B's code; B has not added A", status=st,
                 identity=(added or {}).get("identity") if isinstance(added, dict) else None)
    if st not in (200, 201):
        ctx.step.fail("request:add_NOT", "the add by ID alone was refused: the person's announce package was not "
                      "found through the linked nodes" if by_id else "the add by code was refused", [a],
                      r"contact|code|looked the person up", seen=str(added)[:300])
        raise MeshError("add refused")

    def request_of(n: Node, who: str) -> Optional[Dict[str, Any]]:
        st, inv = n.api("GET", "/v1/self/invites")
        reqs = (inv or {}).get("contact_requests") if isinstance(inv, dict) else None
        return next((r for r in (reqs or []) if r.get("requester_key_id") == who), None)

    t0 = time.monotonic()
    try:
        entry = wait_for(f"{b.name} to see {a.name}'s request", lambda: request_of(b, a.person), wait)
        ctx.step("request:seen", proves="B's inbox shows A's contact request", secs=round(time.monotonic() - t0, 1),
                 accept=entry.get("accept"))
    except MeshError:
        ctx.step.fail("request:seen_NOT", "A's request never reached B's contact_requests", [a, b],
                      r"contacts:|addressed|asked the linked|withheld|person", last=str(b.api("GET", "/v1/self/invites"))[:300])
        raise
    acc = entry.get("accept") or {}
    st, back = b.api(acc.get("method", "POST"), acc.get("path", "/v1/contacts"), acc.get("body"))
    ctx.step("request:accept", proves="B accepts with the entry's own accept call (add back by fed ID)", status=st,
             answer=str(back)[:200] if st >= 300 else None)
    if st not in (200, 201):
        ctx.step.fail("request:accept_NOT", "the accept call was refused", [b], r"contact", seen=str(back)[:300])
        raise MeshError("accept refused")
    try:
        wait_for("the request to leave B's list", lambda: True if request_of(b, a.person) is None else None, 30)
        ctx.step("request:cleared", proves="an accepted request leaves the list")
    except MeshError:
        ctx.step.fail("request:cleared_NOT", "the request stayed after B added A back", [b], r"contact")

    def mutual(n: Node, who: str) -> Optional[bool]:
        st, c = n.api("GET", "/v1/contacts")
        rows = (c or {}).get("contacts") if isinstance(c, dict) else None
        return True if any(r.get("identity") == who and r.get("mutual") is True for r in (rows or [])) else None

    for n, other in ((b, a), (a, b)):
        t0 = time.monotonic()
        try:
            wait_for(f"{n.name}'s row for {other.name} to read mutual", lambda n=n, other=other: mutual(n, other.person), wait)
            ctx.step(f"request:mutual:{n.name}", proves="the row reads mutual once the other person added back",
                     secs=round(time.monotonic() - t0, 1))
        except MeshError:
            ctx.step.fail(f"request:mutual_NOT:{n.name}", "the contact row never read mutual", [a, b],
                          r"contacts:|addressed|withheld", last=str(n.api("GET", "/v1/contacts"))[:300])
            raise


def stage_contact_request_away(ctx: Ctx) -> None:
    """The contact is AWAY when it is added: the sealed request is held by the
    canonical (the mail forwarder) and delivered when the contact's node
    returns (CC 5.4.6, first contact through a forwarder)."""
    a, b = ctx.pair()
    canon = ctx.mesh.canonicals[0]
    wait = ctx.args.arrive_wait
    # The canonical was claimed AFTER its mesh started: the server tells edge
    # it is owned at the claim (`set_owned`, edge 47.1.3), so it holds mail
    # with no restart.
    for n in (a, b):
        n.node_code()
        st, _ = n.api("POST", "/v1/federation/announce", {})
        ctx.step(f"away:announce:{n.name}", status=st)
    st, body = b.api("GET", "/v1/self/contact-code")
    code = (body or {}).get("code") if isinstance(body, dict) else None
    # B's announce package (its federation device occurrence included) must be
    # at the canonical before B leaves: that is what A seals to.
    time.sleep(8)

    def mail(n: Node) -> Dict[str, int]:
        st, m = n.api("GET", "/v1/federation/metrics", token=None)
        tot = ((m or {}).get("data") or {}).get("metrics_totals") or {}
        return {k: int(v) for k, v in tot.items() if k.startswith("mesh_mail")}

    before = mail(canon)
    b.stop()
    ctx.step("away:stopped", proves=f"{b.name}'s node is down before it is added")
    st, added = a.api("POST", "/v1/contacts", {"key_id": code})
    ctx.step("away:add", proves="A adds B by code while B's node is down", status=st)
    if st not in (200, 201):
        ctx.step.fail("away:add_NOT", "the add by code was refused", [a], r"contact|code", seen=str(added)[:300])
        raise MeshError("add refused")
    try:
        held = wait_for("the canonical to hold A's sealed request",
                        lambda: (lambda m: m if m.get("mesh_mail_held", 0) > before.get("mesh_mail_held", 0) else None)(mail(canon)),
                        wait, every=2)
        ctx.step("away:held", proves="the canonical holds the sealed request while B is away", canonical_mail=held)
    except MeshError:
        ctx.step.fail("away:held_NOT", "the canonical never held a sealed envelope for the absent contact",
                      [a, canon], r"contacts:|mail|sealed|forward", canonical_mail=mail(canon), before=before)
        raise
    secs = b.start(health_timeout=ctx.args.ready_wait)
    ctx.step("away:returned", secs=secs)

    def request_of(n: Node, who: str) -> Optional[Dict[str, Any]]:
        st, inv = n.api("GET", "/v1/self/invites")
        reqs = (inv or {}).get("contact_requests") if isinstance(inv, dict) else None
        return next((r for r in (reqs or []) if r.get("requester_key_id") == who), None)

    t0 = time.monotonic()
    try:
        wait_for(f"{b.name} to see {a.name}'s request", lambda: request_of(b, a.person), wait)
        ctx.step("away:seen", proves="the returned contact sees the request", secs=round(time.monotonic() - t0, 1),
                 canonical_mail=mail(canon))
    except MeshError:
        ctx.step.fail("away:seen_NOT", "the request never reached the returned contact", [a, b, canon],
                      r"contacts:|mail|sealed|envelope|carried", canonical_mail=mail(canon),
                      last=str(b.api("GET", "/v1/self/invites"))[:300])
        raise


def stage_codes(ctx: Ctx) -> None:
    """CODES ARE THE ONLY LINK. Each person announces their node (the first-run
    wizard's step), then every pair exchanges person contact codes. No node
    bootstraps to any other: a link exists only if the node dials the address
    in the code it was given."""
    people = [x for x in ctx.mesh.people if x.token]
    wait = ctx.args.arrive_wait
    for n in people:
        n.node_code()  # learn the node's key id
        boot = n.dial or "none"
        ctx.step(f"codes:isolated:{n.name}", proves="this node bootstraps to nobody", bootstrap=boot)
        # HARNESS_CODES_ALLOW_BOOTSTRAP=1: the same exchange on nodes that
        # bootstrap to a canonical (the agent's cross-NAT pair, #944).
        if n.dial and os.environ.get("HARNESS_CODES_ALLOW_BOOTSTRAP") != "1":
            ctx.step.fail(f"codes:isolated_NOT:{n.name}", "the codes-only stage needs nodes with no bootstrap",
                          [n], r"bootstrap")
        st, body = n.api("POST", "/v1/federation/announce", {})
        ctx.step(f"codes:announce:{n.name}", proves="the owner announces their node (ownership readable by a "
                 "contact's node)", status=st, body=str(body)[:160])
        if st not in (200, 201):
            ctx.step.fail(f"codes:announce_NOT:{n.name}", "the announce was refused", [n], r"announce|owner")
    codes: Dict[str, str] = {}
    for n in people:
        st, body = n.api("GET", "/v1/self/contact-code")
        code = (body or {}).get("code") if isinstance(body, dict) else None
        hints = sum(int(x.get("dial_hints") or 0) for x in (body or {}).get("included_nodes", [])) if isinstance(body, dict) else 0
        ctx.step(f"codes:own_code:{n.name}", proves="the person's code names their node and carries its address",
                 status=st, included=len((body or {}).get("included_nodes", [])) if isinstance(body, dict) else 0,
                 dial_hints=hints, reachable_without_directory=(body or {}).get("reachable_without_directory"))
        if st != 200 or not code or hints < 1:
            ctx.step.fail(f"codes:own_code_NOT:{n.name}", "the person's code must include the node with a dial "
                          "hint, or it links nothing", [n], r"contact|code")
            raise MeshError(f"{n.name} has no usable contact code: {body}")
        codes[n.name] = code
    for a in people:
        for b in people:
            if a is b:
                continue
            st, body = a.api("POST", "/v1/contacts", {"key_id": codes[b.name]})
            ok = st in (200, 201) and isinstance(body, dict) and body.get("identity") == b.person
            ctx.step(f"codes:add:{a.name}+{b.name}", proves="a person is added by their code alone",
                     status=st, identity=(body or {}).get("identity") if isinstance(body, dict) else None,
                     device_rows_addressed=(body or {}).get("device_rows_addressed") if isinstance(body, dict) else None,
                     reason=(body or {}).get("device_rows_not_addressed_reason") if isinstance(body, dict) else None)
            if not ok or not body.get("device_rows_addressed"):
                ctx.step.fail(f"codes:add_NOT:{a.name}+{b.name}", "the add must name the person and address this "
                              "person's device rows to them", [a], r"contact|addressed|code", seen=str(body)[:400])
    # A contact with no chat yet: a member the node cannot state is left out,
    # never sent as null. ciris-client 0.6.4 and earlier declare
    # chat_community_id and chat_started as non-null with a default; an
    # explicit null failed their whole contacts list (0.6.7 candidate 1).
    for n in people:
        st, body = n.api("GET", "/v1/contacts")
        rows = (body or {}).get("contacts") or [] if st == 200 else []
        nulls = sorted({k for r in rows for k in ("chat_community_id", "chat_started") if k in r and r[k] is None})
        ctx.step(f"codes:row_no_nulls:{n.name}", proves="a contact row with no chat carries no null for a member "
                 "older clients read as non-null", rows=len(rows), nulls=nulls)
        if st != 200 or not rows or nulls:
            ctx.step.fail(f"codes:row_nulls:{n.name}", "a contact row must leave out chat_community_id and "
                          "chat_started when it has no value, not send null", [n], r"contacts", nulls=nulls)
    # THE LINK: with no bootstrap anywhere, a peer appears only if the code was dialled.
    for a in people:
        for b in people:
            if a is b:
                continue
            t0 = time.monotonic()
            try:
                wait_for(f"{a.name} to be linked to {b.name}'s node", lambda a=a, b=b: _linked_to(a, b), wait)
                ctx.step(f"codes:linked:{a.name}->{b.name}", proves="the code's address was dialled: the two nodes "
                         "hold a link with no mesh in common", secs=round(time.monotonic() - t0, 1))
            except MeshError:
                ctx.step.fail(f"codes:linked_NOT:{a.name}->{b.name}", "no link to the contact's node: the code's "
                              "dial hint was not dialled, or the dial did not open",
                              [a, b], r"contact|dial|link|route|code")
                raise


def _linked_to(a: Node, b: Node) -> bool:
    st, body = a.api("GET", "/v1/federation/peers")
    return st == 200 and bool(b.node_key_id) and b.node_key_id in json.dumps(body)


def stage_codes_chat(ctx: Ctx) -> None:
    """A pair chat started from the app's own calls, with NO introduction:
    A opens a chat with B's person; B accepts from the inbox; a message each
    way; the room is a pair chat on both sides."""
    a, b = _people(ctx, 2)
    wait = ctx.args.arrive_wait
    st, chat = a.api("POST", "/v1/chat", {"key_id": b.person})
    room = (chat or {}).get("community_id") if isinstance(chat, dict) else None
    left = bool((chat or {}).get("invitation_id")) if isinstance(chat, dict) else False
    ctx.step("codes_chat:open", proves="A's invitation leaves with no introduction (the invitee's device rows "
             "were fetched from the invitee's node over the code's link)", status=st, room=room, invitation_left=left,
             refused=(chat or {}).get("invitation_refused") if isinstance(chat, dict) else None)
    if not room or not left:
        ctx.step.fail("codes_chat:open_NOT", "POST /v1/chat with only a person's key must leave an invitation",
                      [a, b], r"chat|invit|binding|fetch|route|dial")
        raise MeshError(f"no invitation: {chat}")
    ctx.values["room"] = room
    t0 = time.monotonic()
    try:
        wait_for(f"{b.name} to hold the invitation", lambda: _invited(b, room), wait)
    except MeshError:
        ctx.step.fail("codes_chat:invited_NOT", "the invitation never reached B's inbox", [a, b], r"invit|deliver|envelope")
        raise
    ctx.step("codes_chat:invited", proves="the invitation crossed", secs=round(time.monotonic() - t0, 1))
    st, body = b.api("POST", f"/v1/self/invites/{room}/accept", {})
    ctx.step("codes_chat:accept", status=st, body=str(body)[:160])
    if st not in (200, 201, 202):
        ctx.step.fail("codes_chat:accept_NOT", "B could not accept", [b], r"invit|accept|room")
        raise MeshError(f"accept {st}: {body}")
    _seated(ctx, "codes_chat", room, [a, b], wait)
    for n, other in ((a, b), (b, a)):
        st, row = n.api("GET", f"/v1/communities/{room}")
        row = row if isinstance(row, dict) and row.get("community_id") else (row or {}).get("data", {})
        ok = row.get("is_pair_room") is True and row.get("chat_with") == other.person
        ctx.step(f"codes_chat:pair:{n.name}", proves="the room is this person's pair chat with the other",
                 is_pair_room=row.get("is_pair_room"), chat_with_other=row.get("chat_with") == other.person)
        if not ok:
            ctx.step.fail(f"codes_chat:pair_NOT:{n.name}", "both sides must read the room as their pair chat",
                          [n], r"pair|chat")
    for src, dst in ((a, b), (b, a)):
        deliver(ctx, src, dst, room, f"{src.name} to {dst.name} {os.urandom(3).hex()}", wait, label=":codes")


def _seating_or_ok(st: int, body: Any) -> bool:
    """A 2xx, or the retryable 409 `community.seating` (CIRISServer#960)."""
    return st < 300 or (st == 409 and isinstance(body, dict) and body.get("reason_id") == "community.seating")


def stage_seat_gap(ctx: Ctx) -> None:
    """What a person does: accept the invitation and type at once. B accepts
    and, with NO wait for the seat, reads the room and sends ONE message; A
    sends one in the same instant. Neither call may answer 404: while the
    seat is confirmed the node answers 409 `community.seating`, which a
    client retries (CIRISServer#960; field report 2026-12-08, where two
    messages sent in this window were dropped). Then B's held message goes
    out on retry, and each side opens the other's, the one A wrote before B
    was seated included."""
    a, b = _people(ctx, 2)
    wait = ctx.args.arrive_wait
    st, chat = a.api("POST", "/v1/chat", {"key_id": b.person})
    room = (chat or {}).get("community_id") if isinstance(chat, dict) else None
    if not room or not (chat or {}).get("invitation_id"):
        ctx.step.fail("seat_gap:open_NOT", "POST /v1/chat must leave an invitation", [a, b], r"chat|invit|binding|fetch")
        raise MeshError(f"no invitation: {chat}")
    ctx.values["room"] = room
    wait_for(f"{b.name} to hold the invitation", lambda: _invited(b, room), wait)
    st, body = b.api("POST", f"/v1/self/invites/{room}/accept", {})
    if st not in (200, 201, 202):
        ctx.step.fail("seat_gap:accept_NOT", "B could not accept", [b], r"invit|accept|room")
        raise MeshError(f"accept {st}: {body}")
    t0 = time.monotonic()
    # At once, no wait and no retry: the first answers are the test.
    g_st, g_body = b.api("GET", f"/v1/communities/{room}")
    b_text = f"{b.name} at once {os.urandom(3).hex()}"
    s_st, s_body = b.say(room, b_text)
    a_text = f"{a.name} before the seat {os.urandom(3).hex()}"
    a_st, a_body = a.say(room, a_text)
    first = {"read": g_st, "read_reason": (g_body or {}).get("reason_id") if isinstance(g_body, dict) else None,
             "send": s_st, "send_reason": (s_body or {}).get("reason_id") if isinstance(s_body, dict) else None}
    if _seating_or_ok(g_st, g_body) and _seating_or_ok(s_st, s_body):
        ctx.step("seat_gap:first_answers", proves="right after accept the invitee's node answers success or the "
                 "retryable 409 community.seating, never 404", **first)
    else:
        ctx.step.fail("seat_gap:first_answers_NOT", "right after accept the invitee's read or send was refused "
                      "with something a client cannot retry (a 404 drops the message)", [b],
                      r"seating|not_found|no room|accept|proposal", **first)
    if a_st >= 300:
        ctx.step.fail("seat_gap:inviter_send_NOT", "the inviter could not write to its own room", [a], r"chat|room|mint",
                      status=a_st, body=str(a_body)[:200])
    # The client's side of the contract: keep the message, ask again.
    sent_at = None
    tries = 1
    worst = None
    if s_st < 300:
        sent_at = 0.0
    deadline = time.monotonic() + wait
    while sent_at is None and time.monotonic() < deadline:
        time.sleep(1)
        tries += 1
        r_st, r_body = b.say(room, b_text)
        if r_st < 300:
            sent_at = round(time.monotonic() - t0, 1)
        elif not _seating_or_ok(r_st, r_body):
            worst = {"status": r_st, "body": str(r_body)[:200]}
            break
    if sent_at is None:
        ctx.step.fail("seat_gap:retry_NOT", "the invitee's held message never went out on retry", [a, b],
                      r"seating|widening|accept|proposal|binding|deliver", tries=tries, last=worst)
        raise MeshError("the invitee was never seated")
    ctx.step("seat_gap:retry", proves="the held message goes out once the seat is confirmed", secs=sent_at, tries=tries)
    for src, dst, text, tag in ((b, a, b_text, "invitee->inviter"), (a, b, a_text, "inviter_before_seat->invitee")):
        t1 = time.monotonic()
        try:
            wait_for(f"{dst.name} to read it", lambda dst=dst, text=text: _reads(dst, room, text), wait)
            ctx.step(f"seat_gap:{tag}", proves="the message opens on the other node",
                     secs=round(time.monotonic() - t1, 1), since_accept=round(time.monotonic() - t0, 1))
        except MeshError:
            unopened = [m.get("unopened_reason") for m in dst.messages(room) if m.get("unopened_reason")]
            ctx.step.fail(f"seat_gap:{tag}_NOT", "the message never opened on the receiver", [src, dst],
                          r"content row|grant|mint|key_not_held|open_failed|deliver", unopened=unopened)


    # The People row names the chat it opens (CIRISClient#372, #373).
    for n, other in ((a, b), (b, a)):
        st, got = n.api("GET", "/v1/contacts")
        rows = (got or {}).get("contacts") or [] if isinstance(got, dict) else []
        row = next((r for r in rows if r.get("fed_id") == other.person), None) or {}
        ok = row.get("chat_community_id") == room and row.get("chat_started") is True
        if ok:
            ctx.step(f"seat_gap:contact_row:{n.name}", proves="the contact's row carries the person's fed ID and "
                     "the pair room it opens", chat_started=row.get("chat_started"))
        else:
            ctx.step.fail(f"seat_gap:contact_row_NOT:{n.name}", "the contact's row must name the person (fed_id) "
                          "and the pair room (chat_community_id, chat_started)", [n], r"contacts|pair",
                          status=st, row={k: row.get(k) for k in ("fed_id", "chat_community_id", "chat_started")},
                          rows=len(rows))


def _seated(ctx: Ctx, tag: str, room: str, nodes: List[Node], wait: float) -> None:
    """Every node lists the room with `len(nodes)` members."""
    want = len(nodes)

    def count(n: Node) -> Optional[int]:
        st, row = n.api("GET", f"/v1/communities/{room}")
        if st != 200:
            # Reading the inbox is what advances a pending seat on this node.
            n.api("GET", "/v1/self/invites")
            return None
        row = row if isinstance(row, dict) and row.get("community_id") else (row or {}).get("data", {})
        return row.get("member_count")

    for n in nodes:
        t0 = time.monotonic()
        try:
            wait_for(f"{n.name} to read {want} members", lambda n=n: count(n) == want or None, wait)
            ctx.step(f"{tag}:seated:{n.name}", proves=f"this node reads the room with {want} members",
                     secs=round(time.monotonic() - t0, 1))
        except MeshError:
            ctx.step.fail(f"{tag}:seated_NOT:{n.name}", f"this node never read the room with {want} members",
                          nodes, r"room|widening|accept|proposal|binding|deliver", seen=count(n))
            raise


def _call_all(ctx: Ctx, room: str, nodes: List[Node], label: str) -> None:
    """EVERY member hears EVERY other: the first rings, the rest answer, and
    an audio frame from each opens on each other's call socket."""
    wait = min(ctx.args.arrive_wait, 90)
    first = nodes[0]
    st, joined = first.api("POST", f"/v1/chat/{room}/call", {"alert": "ring", "video": False})
    call_id = (joined or {}).get("call_id") if isinstance(joined, dict) else None
    ctx.step(f"{label}:open", proves=f"{first.name} rings the room", status=st, call_id=call_id)
    if st != 200:
        ctx.step.fail(f"{label}:open_NOT", "the call did not open", [first], r"call")
        raise MeshError(f"no call: {joined}")
    for n in nodes[1:]:
        try:
            wait_for(f"{n.name} to hear the ring", lambda n=n: _ringing(n, room), wait, every=1)
        except MeshError:
            ctx.step.fail(f"{label}:ring_NOT:{n.name}", "the ring never arrived", nodes, r"ring|call")
        st, j = n.api("POST", f"/v1/chat/{room}/call", {"video": False})
        same = st == 200 and (j or {}).get("call_id") == call_id
        ctx.step(f"{label}:answer:{n.name}", proves="the answer lands in the same call", status=st, same_call=same)
        if not same:
            ctx.step.fail(f"{label}:answer_NOT:{n.name}", "the answer must join the ringing call", nodes, r"call|join")
            raise MeshError(f"{n.name} is not in the call")
    socks = {n.name: WebSocket(n.url, f"/v1/chat/{room}/call/frames", n.token) for n in nodes}
    tags = {n.name: b"hx-" + n.name.encode() + b"-" + os.urandom(6).hex().encode() for n in nodes}
    heard: Dict[str, set] = {n.name: set() for n in nodes}
    want = {n.name: {m.name for m in nodes if m is not n} for n in nodes}
    stop = threading.Event()

    def pump(name: str) -> None:
        ws = socks[name]
        while not stop.is_set() and heard[name] != want[name]:
            r = ws.recv(timeout=1)
            if r and r[0] == 0x2:
                for other, tag in tags.items():
                    if other != name and tag in r[1]:
                        heard[name].add(other)

    threads = [threading.Thread(target=pump, args=(n.name,), daemon=True) for n in nodes]
    for t in threads:
        t.start()
    t0 = time.monotonic()
    deadline = t0 + wait
    sent = 0
    while time.monotonic() < deadline and any(heard[n.name] != want[n.name] for n in nodes):
        for n in nodes:
            # call_frames VERSION 1, codec 0xFF (opaque: audio), base layer.
            socks[n.name].send(0x2, bytes([1, 0xFF, 0, 0, 0]) + tags[n.name] + os.urandom(64))
        sent += 1
        time.sleep(0.2)
    stop.set()
    for t in threads:
        t.join(timeout=3)
    states = {n.name: ((n.api("GET", f"/v1/chat/{room}/call")[1] or {}).get("joined") or {}) for n in nodes}
    ok = all(heard[n.name] == want[n.name] for n in nodes)
    ctx.step(f"{label}:heard", proves="an audio frame from every member opens on every other member's socket",
             secs=round(time.monotonic() - t0, 1), rounds=sent,
             heard={k: sorted(v) for k, v in heard.items()},
             attendees={k: len(v.get("attendees") or []) for k, v in states.items()},
             legs={k: v.get("legs") for k, v in states.items()})
    if not ok:
        missing = {k: sorted(want[k] - heard[k]) for k in heard if want[k] != heard[k]}
        ctx.step.fail(f"{label}:heard_NOT", "not every member heard every other", nodes,
                      r"call|frame|stream|leg|roster|alm|media", missing=missing)
    for ws in socks.values():
        try:
            ws.close()
        except Exception:  # noqa: BLE001
            pass
    for n in reversed(nodes):
        n.api("DELETE", f"/v1/chat/{room}/call")
    time.sleep(2)


def stage_call3(ctx: Ctx) -> None:
    """A call of THREE in the room of three: everyone hears everyone."""
    room = ctx.values.get("room3")
    if not room:
        raise MeshError("the call of three follows codes_room3")
    _call_all(ctx, room, _people(ctx, 3), "call3")


def stage_call_pair(ctx: Ctx) -> None:
    """A call of two in the pair room: each hears the other."""
    room = ctx.values.get("room")
    if not room:
        raise MeshError("the pair call follows a chat stage")
    n = ctx.values.get("pair_calls", 0) + 1
    ctx.values["pair_calls"] = n
    _call_all(ctx, room, _people(ctx, 2), f"call_pair{n}")


def stage_call_both(ctx: Ctx) -> None:
    """Both members press call inside one second (CIRISServer#955).

    Neither has the other's ring when it joins, so each OPENS a call. The
    room must still end up with one call: the same call id on both, two
    attendees, and a frame across."""
    import threading
    a, b = ctx.pair()
    room = ctx.values.get("room")
    if not room:
        raise MeshError("the call follows a chat stage")
    wait = ctx.args.arrive_wait
    out: Dict[str, Any] = {}

    def press(n: Node) -> None:
        out[n.name] = n.api("POST", f"/v1/chat/{room}/call", {"alert": "ring", "video": True})

    ts = [threading.Thread(target=press, args=(n,)) for n in (a, b)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    (sa, ja), (sb, jb) = out[a.name], out[b.name]
    ctx.values["both_first_ids"] = {a.name: (ja or {}).get("call_id"), b.name: (jb or {}).get("call_id")}
    ctx.step("call_both:pressed", proves="both members join inside one second, before either holds the other's ring",
             status=[sa, sb], opened=[(ja or {}).get("opened"), (jb or {}).get("opened")],
             same_call_at_once=(ja or {}).get("call_id") == (jb or {}).get("call_id"))
    if sa != 200 or sb != 200:
        ctx.step.fail("call_both:pressed_NOT", "both joins must answer", [a, b], r"call")
        return

    def one_call() -> Optional[Any]:
        va = a.api("GET", f"/v1/chat/{room}/call")[1] or {}
        vb = b.api("GET", f"/v1/chat/{room}/call")[1] or {}
        ja2, jb2 = va.get("joined") or {}, vb.get("joined") or {}
        same = ja2.get("call_id") and ja2.get("call_id") == jb2.get("call_id")
        both = len(ja2.get("attendees") or []) >= 2 and len(jb2.get("attendees") or []) >= 2
        return (ja2, jb2) if same and both else None

    t0 = time.monotonic()
    try:
        ja2, jb2 = wait_for("the two calls to become one", one_call, min(wait, 60), every=1)
        ctx.values["both_kept_id"] = ja2.get("call_id")
        ctx.step("call_both:one_call", proves="the room has ONE call: the same call id on both, two attendees on each",
                 secs=round(time.monotonic() - t0, 1), legs=[ja2.get("legs"), jb2.get("legs")])
        media(ctx, a, b, room, ":both")
    except MeshError:
        va = (a.api("GET", f"/v1/chat/{room}/call")[1] or {}).get("joined") or {}
        vb = (b.api("GET", f"/v1/chat/{room}/call")[1] or {}).get("joined") or {}
        ctx.step.fail("call_both:one_call_NOT", "each member opened its own call and neither joined the other's "
                      "(CIRISServer#955): two call ids, one attendee each, both rings run out", [a, b],
                      r"call: (joined|ringing)|opened", call_ids=[str(va.get("call_id"))[:12], str(vb.get("call_id"))[:12]],
                      attendees=[len(va.get("attendees") or []), len(vb.get("attendees") or [])],
                      media_tokens={n.name: {k: v for k, v in ((n.api("GET", "/v1/federation/metrics", token=None)[1] or {})
                                    .get("data", {}).get("metrics_totals") or {}).items()
                                    if k.startswith("mesh_media_")} for n in (a, b)})
    for n in (b, a):
        n.api("DELETE", f"/v1/chat/{room}/call")


def stage_call_after_both(ctx: Ctx) -> None:
    """After two calls became one and both left: the member whose call was
    KEPT calls again. It must open a NEW call that rings the other, not walk
    into the call that gave way (whose row is minutes old)."""
    a, b = ctx.pair()
    room = ctx.values["room"]
    first = ctx.values.get("both_first_ids") or {}
    kept = ctx.values.get("both_kept_id")
    if not kept:
        raise MeshError("the call follows call_both")
    stayed, gave = (a, b) if first.get(a.name) == kept else (b, a)
    time.sleep(2)
    st, j = stayed.api("POST", f"/v1/chat/{room}/call", {"alert": "ring"})
    new_id = (j or {}).get("call_id")
    fresh = st == 200 and new_id not in (kept, first.get(gave.name))
    ctx.step("call_after_both:open", proves="the member whose call was kept opens a NEW call (not the kept one, "
             "not the one that gave way)", status=st, who=stayed.name, new_call=fresh)
    if not fresh:
        ctx.step.fail("call_after_both:open_NOT", "pressing call after two calls became one walked into a call "
                      "that is over", [stayed, gave], r"call: (joined|joining|left)",
                      joined=str(new_id)[:12], kept=str(kept)[:12], gave_way=str(first.get(gave.name))[:12])
    try:
        wait_for(f"{gave.name} to hear the ring", lambda: _ringing(gave, room), min(ctx.args.arrive_wait, 45), every=1)
        ctx.step("call_after_both:ringing", proves="the other member hears the new call ring")
    except MeshError:
        ctx.step.fail("call_after_both:ringing_NOT", "the new call rang nobody", [stayed, gave], r"ring|call")
    for n in (gave, stayed):
        n.api("DELETE", f"/v1/chat/{room}/call")


def _direct(n: Node) -> Dict[str, int]:
    """A node's direct-link tokens (edge totals since boot), with the two that
    say whether a code's hint attached an interface to the peer."""
    st, m = n.api("GET", "/v1/federation/metrics", token=None)
    tot = ((m or {}).get("data") or {}).get("metrics_totals") or {}
    return {k: int(v) for k, v in tot.items() if k.startswith(("direct_", "mesh_code_hint", "mesh_owner_rows"))}


def stage_direct_after_accept(ctx: Ctx) -> None:
    """A direct link forms only after the contact is accepted (Eric
    2026-10-30 "only after consent can we go direct", confirmed 2026-12-08).
    A adds B; while B has not accepted, B accepts no direct link from A and
    neither node holds one (a punch shows each node the other's public
    address). After B accepts, the link goes direct. The two nodes cannot dial
    each other (`pair-hidden-via-canonical`), so the link is a forwarded one."""
    a, b = ctx.pair()
    wait = ctx.args.arrive_wait
    announce = ctx.values.get("direct_announce", True)
    for n in (a, b):
        n.node_code()
        if announce:
            st, _ = n.api("POST", "/v1/federation/announce", {})
            ctx.step(f"direct:announce:{n.name}", status=st)
    # Each node must hold a PATH to the other before the add: a request on a
    # link whose path the responder does not know is answered "busy" (edge
    # 47.2.1), which is not the store's answer and costs the proposer a retry
    # window. Announces cross the canonical within a few seconds.
    time.sleep(float(ctx.values.get("direct_settle", 15)))
    if ctx.values.get("add_by") == "id":
        st, added = a.api("POST", "/v1/contacts", {"key_id": b.person}, timeout=40)
    else:
        st, body = b.api("GET", "/v1/self/contact-code")
        st, added = a.api("POST", "/v1/contacts", {"key_id": (body or {}).get("code")})
    t_add = time.monotonic()
    ctx.step("direct:add", proves="A adds B; B has not added A", status=st)
    if st not in (200, 201):
        ctx.step.fail("direct:add_NOT", "the add was refused", [a], r"contact|code", seen=str(added)[:300])
        raise MeshError("add refused")

    def request_of(n: Node, who: str) -> Optional[Dict[str, Any]]:
        st, inv = n.api("GET", "/v1/self/invites")
        reqs = (inv or {}).get("contact_requests") if isinstance(inv, dict) else None
        return next((r for r in (reqs or []) if r.get("requester_key_id") == who), None)

    entry: Dict[str, Any] = {}
    if announce:
        try:
            entry = wait_for(f"{b.name} to see {a.name}'s request", lambda: request_of(b, a.person), wait)
        except MeshError:
            ctx.step.fail("direct:request_NOT", "A's request never reached B", [a, b], r"contacts:|withheld|person")
            raise
        ctx.step("direct:request_seen", proves="the request crossed the canonical", secs=round(time.monotonic() - t_add, 1))
    else:
        # Two people who have not announced connect by handing over their
        # codes (CC on CIRISPersist#1140): no request crosses before B has
        # added A, because nothing of B's is A's to receive until then. B's
        # acceptance below is B adding A by A's code.
        st, body = a.api("GET", "/v1/self/contact-code")
        entry = {"accept": {"method": "POST", "path": "/v1/contacts", "body": {"key_id": (body or {}).get("code")}}}
        ctx.step("direct:code_handed", proves="A's code is handed to B (no request crosses for people who have "
                 "not announced)", status=st)
    # The hold: long enough for A's proposal, B's 4 s standing wait, and A's
    # first retry (edge's base is 60 s).
    hold = float(ctx.values.get("direct_hold", 75))
    seen_up: List[str] = []
    end = time.monotonic() + hold
    while time.monotonic() < end:
        da, db = _direct(a), _direct(b)
        if da.get("direct_up") or db.get("direct_up") or da.get("direct_accepted") or db.get("direct_accepted"):
            seen_up.append(f"{round(time.monotonic() - t_add, 1)}s a={da} b={db}")
            break
        time.sleep(2)
    da, db = _direct(a), _direct(b)
    lines = [l[l.index("direct link"):][:160] for n in (a, b) for l in n.grep(r"direct link: (proposing|accepting|a peer's proposal)|direct link ESTABLISHED")[-3:]]
    if seen_up:
        ctx.step.fail("direct:before_accept_NOT", "a direct link was accepted or came up BEFORE the contact was "
                      "accepted: a person who only holds the other's code learned that node's public address",
                      [a, b], r"direct link|CONTACT", first=seen_up[0][:600], lines=lines)
        raise MeshError("direct link before acceptance")
    asked = sum(db.get(k, 0) for k in ("direct_request_refused_no_standing", "direct_request_not_yet"))
    ctx.step("direct:before_accept", proves=f"for {int(hold)} s after the request arrived, B accepted no direct link "
             "and neither node held one", a=da, b=db,
             proposed_by_a=da.get("direct_proposed", 0), refused_by_b=asked)
    if not asked and not da.get("direct_skipped_no_standing"):
        # Silence proves nothing: on one host a link that is a neighbour is never proposed on.
        ctx.step.fail("direct:asked_NOT", "no proposal reached B and A skipped none: the hold was not exercised "
                      "(is the link forwarded? `direct_link_seen_forwarded`, edge 47.2.2)", [a, b],
                      r"direct link|code hint", a=da, b=db)
        raise MeshError("the hold was not exercised")
    acc = entry.get("accept") or {}
    st, back = b.api(acc.get("method", "POST"), acc.get("path", "/v1/contacts"), acc.get("body"))
    t_acc = time.monotonic()
    ctx.step("direct:accept", proves="B accepts the contact", status=st)
    if st not in (200, 201):
        ctx.step.fail("direct:accept_NOT", "the accept call was refused", [b], r"contact", seen=str(back)[:300])
        raise MeshError("accept refused")

    def gone_direct() -> Optional[Tuple[Dict[str, int], Dict[str, int]]]:
        x, y = _direct(a), _direct(b)
        if x.get("direct_up") and y.get("direct_up"):
            return x, y
        return None

    try:
        da2, db2 = wait_for("the link to go direct after acceptance", gone_direct, max(wait, 90), every=1)
        ctx.step("direct:after_accept", proves="after B accepts, the link goes direct on both nodes; the proposal "
                 "that goes through is B's (its store changed), not a late retry of A's",
                 secs=round(time.monotonic() - t_acc, 1), a=da2, b=db2,
                 proposed_by_b=db2.get("direct_proposed", 0), accepted_by_a=da2.get("direct_accepted", 0))
    except MeshError:
        da2, db2 = _direct(a), _direct(b)
        answered = (db2.get("direct_proposed", 0) and da2.get("direct_accepted", 0)) or \
                   (da2.get("direct_proposed", 0) > da.get("direct_proposed", 0) and db2.get("direct_accepted", 0))
        if answered:
            # The answer is the gate; the punch is the field job's (two NATs).
            ctx.step("direct:after_accept", proves="after B accepts, a proposal is ACCEPTED (the punch itself did not "
                     "complete on this host: see the failure tokens)", punched=False, a=da2, b=db2)
        else:
            # Recorded as a failure, and the scenario goes on: whether the
            # pair can chat over the relay is a separate fact worth having.
            ctx.step.fail("direct:after_accept_NOT", "after B accepted, no direct link was accepted within the wait",
                          [a, b], r"direct link|CONTACT", a=da2, b=db2, waited_s=round(time.monotonic() - t_acc, 1))


def _tcp_bytes(pid: int) -> Tuple[int, int]:
    """(bytes received, bytes sent) over every TCP socket the process holds
    now, from the kernel's tcp_info (`ss -tinp`). The relay's mesh links are
    TCP; a socket that closed inside the window drops out, so keep windows
    short and the links up."""
    out = subprocess.run(["ss", "-tinpH"], capture_output=True, text=True, timeout=10).stdout
    rx = tx = 0
    owned = False
    for line in out.splitlines():
        if not line.startswith((" ", "\t")):
            owned = f"pid={pid}," in line
            continue
        if owned:
            m1 = re.search(r"bytes_received:(\d+)", line)
            m2 = re.search(r"bytes_sent:(\d+)", line)
            rx += int(m1.group(1)) if m1 else 0
            tx += int(m2.group(1)) if m2 else 0
    return rx, tx


# The relay's bytes on the wire per byte of media, per direction. From the
# wire format (edge #1107): video carries ~245 B of media in a ~540 B packet
# (~2.2x), voice 60 B of Opus in a ~350 B datagram (~5.8x). A change that adds
# per-packet bytes, or carries a leg twice, goes red here, not on the seat's bill.
RELAY_BOUND = {"video": 3.0, "voice": 7.0}


def stage_relay_cost(ctx: Ctx) -> None:
    """A call between two nodes that reach each other only through the
    canonical: A streams video, then voice, to B; the canonical's TCP bytes in
    and out over each stream, against the media A sent, minus the canonical's
    own bytes over an idle window of the same length (Eric 2026-12-08: catch
    the relay's overhead factor on every run)."""
    a, b = ctx.pair()
    canon = ctx.mesh.canonicals[0]
    room = ctx.values.get("room")
    if not room or not canon.proc:
        raise MeshError("relay_cost follows codes_chat on a topology with a canonical")
    # A video call: its stream is published with fragment framing, so a
    # frame over one chunk's 245 media bytes is split, as a real client's is.
    st, _ = a.api("POST", f"/v1/chat/{room}/call", {"alert": "ring", "video": True})
    try:
        wait_for(f"{b.name} to hear the ring", lambda: _ringing(b, room), min(ctx.args.arrive_wait, 60), every=1)
    except MeshError:
        ctx.step.fail("relay_cost:ring_NOT", "B never heard A's ring", [a, b], r"ring|call")
        raise
    st2, jb = b.api("POST", f"/v1/chat/{room}/call", {"video": True})
    ctx.step("relay_cost:call", proves="A rings, B answers", status=[st, st2])
    wa = WebSocket(a.url, f"/v1/chat/{room}/call/frames", a.token)
    wb = WebSocket(b.url, f"/v1/chat/{room}/call/frames", b.token)
    got = {"bytes": 0, "frames": 0}
    stop = threading.Event()

    def pump() -> None:
        while not stop.is_set():
            r = wb.recv(timeout=0.5)
            if r and r[0] == 0x2:
                got["frames"] += 1
                got["bytes"] += max(0, len(r[1]) - 5)

    th = threading.Thread(target=pump, daemon=True)
    th.start()
    pid = canon.proc.pid
    secs = float(ctx.values.get("relay_secs", 15))
    # Media must flow before the window opens: the legs take a moment.
    end = time.monotonic() + 30
    while time.monotonic() < end and not got["frames"]:
        wa.send(0x2, bytes([1, 0x01, 0, 0, 0]) + os.urandom(1200))
        time.sleep(0.1)
    if not got["frames"]:
        ctx.step.fail("relay_cost:media_NOT", "no frame crossed the canonical before the window", [a, b, canon],
                      r"call|frame|leg|media")
        stop.set(); wa.close(); wb.close()
        raise MeshError("no media")
    time.sleep(2)
    r0 = _tcp_bytes(pid)
    time.sleep(secs)
    r1 = _tcp_bytes(pid)
    idle = (r1[0] - r0[0], r1[1] - r0[1])
    results = {}
    failed = []
    for kind, codec, size, per_s in (("video", 0x01, 1200, 25), ("voice", 0xFF, 60, 50)):
        got["bytes"] = got["frames"] = 0
        sent = 0
        t0 = _tcp_bytes(pid)
        start = time.monotonic()
        n = 0
        while time.monotonic() - start < secs:
            wa.send(0x2, bytes([1, codec, 0, 0, 0]) + os.urandom(size))
            sent += size
            n += 1
            ahead = n / per_s - (time.monotonic() - start)
            if ahead > 0:
                time.sleep(ahead)
        time.sleep(1.5)
        t1 = _tcp_bytes(pid)
        rx = max(0, t1[0] - t0[0] - idle[0])
        tx = max(0, t1[1] - t0[1] - idle[1])
        ratio = round(max(rx, tx) / sent, 2) if sent else None
        results[kind] = {"payload_sent": sent, "payload_delivered": got["bytes"],
                         "relay_in": rx, "relay_out": tx, "ratio_in": round(rx / sent, 2), "ratio_out": round(tx / sent, 2),
                         "bound": RELAY_BOUND[kind]}
        if ratio is None or ratio > RELAY_BOUND[kind] or got["bytes"] < sent * 0.5:
            failed.append(kind)
    stop.set()
    th.join(timeout=3)
    wa.close()
    wb.close()
    for n_ in (a, b):
        n_.api("DELETE", f"/v1/chat/{room}/call")
    ctx.step("relay_cost:bytes", proves="the relay's bytes in and out per byte of media stay under the bound "
             "(video 3.0x, voice 7.0x); the canonical's idle bytes over the same window are taken off",
             idle_in=idle[0], idle_out=idle[1], secs=secs, **results)
    if failed:
        ctx.step.fail("relay_cost:bytes_NOT", f"the relay carried more than the bound per media byte, or under "
                      f"half the media arrived: {failed}", [canon], r"media|leg|relay", **results)


def stage_call_again(ctx: Ctx) -> None:
    """PRESSING CALL AFTER A CALL ENDED RINGS: (a) A rings, B declines, A
    leaves, B presses call 3 s later; (b) the two talk, both leave, B presses
    call 5 s later. Each time B must open a NEW call that rings A, never walk
    alone into the call that just ended (Client 12-06)."""
    room = ctx.values.get("room")
    if not room:
        raise MeshError("call_again follows a chat stage")
    a, b = _people(ctx, 2)
    wait = min(ctx.args.arrive_wait, 60)

    def ring(frm: Node, to: Node, label: str, not_ids: List[str]) -> Optional[str]:
        st, j = frm.api("POST", f"/v1/chat/{room}/call", {"alert": "ring", "video": False})
        cid = (j or {}).get("call_id") if isinstance(j, dict) else None
        fresh = st == 200 and bool(cid) and cid not in not_ids
        heard = False
        if fresh:
            try:
                wait_for(f"{to.name} to hear {frm.name}'s ring", lambda: _ringing(to, room), wait, every=1)
                heard = True
            except MeshError:
                heard = False
        ctx.step(f"call_again:{label}", proves=f"{frm.name} pressing call opens a new call and {to.name} is rung",
                 status=st, new_call=fresh, rung=heard, call_id=cid)
        if not (fresh and heard):
            ctx.step.fail(f"call_again:{label}_NOT", "pressing call joined the call that had ended, or nobody was rung",
                          [frm, to], r"call: join|call: left|ring|withdrawn", earlier=not_ids, got=cid)
        return cid

    first = ring(a, b, "a_rings", [])
    st, said = b.api("POST", f"/v1/chat/{room}/call/decline", {"reason": "busy"})
    ctx.step("call_again:declined", proves="B declines", status=st)
    a.api("DELETE", f"/v1/chat/{room}/call")
    time.sleep(3)
    second = ring(b, a, "after_decline", [first or ""])
    st, j = a.api("POST", f"/v1/chat/{room}/call", {"video": False})
    ctx.step("call_again:answered", proves="A answers B's call: the same call", status=st,
             same_call=isinstance(j, dict) and j.get("call_id") == second)
    time.sleep(3)
    for n in (a, b):
        n.api("DELETE", f"/v1/chat/{room}/call")
    time.sleep(5)
    third = ring(b, a, "after_a_call_ended", [first or "", second or ""])
    b.api("DELETE", f"/v1/chat/{room}/call")
    a.api("POST", f"/v1/chat/{room}/call/decline", {"reason": "busy"})
    time.sleep(3)
    # The opener's side too: A, who was rung and never answered the third.
    fourth = ring(a, b, "the_other_way", [first or "", second or "", third or ""])
    # A call that ended by both leaving, then B's node restarts, then B
    # presses call (Client 12-06: 12 s after the restart B joined the ended
    # call, opened=false, and A was never rung).
    st, j = b.api("POST", f"/v1/chat/{room}/call", {"video": False})
    ctx.step("call_again:answered2", proves="B answers A's call", status=st,
             same_call=isinstance(j, dict) and j.get("call_id") == fourth)
    time.sleep(3)
    for n in (b, a):
        n.api("DELETE", f"/v1/chat/{room}/call")
    time.sleep(2)
    b.stop()
    b.start(health_timeout=ctx.args.ready_wait)
    b.login()
    try:
        wait_for("the two nodes to be linked again", lambda: _linked_to(b, a) and _linked_to(a, b), wait, every=1)
    except MeshError:
        ctx.step.fail("call_again:relinked_NOT", "the nodes did not link again after B's restart", [a, b], r"dial|link")
    time.sleep(8)
    fifth = ring(b, a, "after_a_restart", [first or "", second or "", third or "", fourth or ""])
    b.api("DELETE", f"/v1/chat/{room}/call")
    a.api("POST", f"/v1/chat/{room}/call/decline", {"reason": "busy"})
    # ...and the opener restarting: B opened the fifth and left it alone.
    time.sleep(2)
    b.stop()
    b.start(health_timeout=ctx.args.ready_wait)
    b.login()
    try:
        wait_for("the two nodes to be linked again", lambda: _linked_to(b, a) and _linked_to(a, b), wait, every=1)
    except MeshError:
        pass
    time.sleep(8)
    ring(b, a, "opener_after_a_restart", [first or "", second or "", third or "", fourth or "", fifth or ""])
    b.api("DELETE", f"/v1/chat/{room}/call")
    a.api("POST", f"/v1/chat/{room}/call/decline", {"reason": "busy"})


def stage_second_away(ctx: Ctx) -> None:
    """The second person's node stops (their rows can no longer be fetched)."""
    b = _people(ctx, 2)[1]
    b.stop()
    ctx.step("second_away", proves=f"{b.name}'s node is stopped; {_people(ctx, 2)[0].name} still holds the chat and the contact")


def stage_later_rooms(ctx: Ctx) -> None:
    """ROOMS AFTER THE JOIN (CIRISServer#976): a room the person founds after a
    device joined reaches that device. 0.6.7 seated a device in the person's
    rooms once, at the end of its join, so the Just me room founded on the
    first file (and any chat opened later) never reached a device that was
    already there. Both ways: the first device's file opens on the later one,
    and the later device's file opens on the first."""
    owner, new = ctx.values.get("device_owner"), ctx.values.get("device_new")
    if not owner or not new or not new.token:
        ctx.step.fail("later_rooms:no_device_NOT", "this stage follows add_device, which left no joined device", [])
        return
    wait = max(ctx.args.arrive_wait, 90)

    def write(node: Node, name: str) -> Tuple[Optional[str], bytes]:
        data = os.urandom(6_000)
        st, up = node.api("POST", "/v1/files", {"name": name, "data_base64": base64.b64encode(data).decode()})
        fid = (up or {}).get("attestation_id") if isinstance(up, dict) else None
        ctx.step(f"later_rooms:write:{node.name}", proves="a file is written in Just me", status=st,
                 attestation_id=fid, answer=str(up)[:200] if st >= 300 else None)
        return (fid if st == 201 else None), data

    def opens(node: Node, fid: str, data: bytes) -> Tuple[bool, Dict[str, Any]]:
        last: Dict[str, Any] = {}

        def has() -> Optional[bool]:
            st, d = node.api("GET", "/v1/drive")
            last.update(drive=st, self_rooms=len((d or {}).get("self_rooms") or []) if isinstance(d, dict) else None,
                        listed=fid in json.dumps(d))
            if not last["listed"]:
                return None
            st, f = node.api("GET", f"/v1/files/{fid}")
            last["read"] = st
            return True if st == 200 and base64.b64decode((f or {}).get("data_base64") or "") == data else None
        t0 = time.monotonic()
        try:
            wait_for(f"the file on {node.name}", has, wait, every=2)
            last["seconds"] = round(time.monotonic() - t0, 1)
            return True, last
        except MeshError:
            return False, last

    fid, data = write(owner, "after-join.bin")
    if not fid:
        ctx.step.fail("later_rooms:write_NOT", "the owner's first file in Just me was not written", [owner], r"drive|file")
        return
    ok, seen = opens(new, fid, data)
    ctx.step("later_rooms:reaches_later_device", proves="a Just me room founded after a device joined reaches that "
             "device: the file lists and opens there (CIRISServer#976)", ok=ok, seen=seen)
    if not ok:
        ctx.step.fail("later_rooms:reaches_later_device_NOT", "the file written after the join never opened on the "
                      "device that had joined", [owner, new], r"add-device|rooms|room key|drive", seen=seen)
        return
    fid2, data2 = write(new, "from-later-device.bin")
    if not fid2:
        ctx.step.fail("later_rooms:device_write_NOT", "the later device could not write a file in Just me",
                      [new], r"drive|file|pen")
        return
    ok, seen = opens(owner, fid2, data2)
    rooms = {n.name: (n.api("GET", "/v1/drive")[1] or {}).get("self_rooms") for n in (owner, new)}
    ctx.step("later_rooms:from_later_device", proves="a file the later device writes opens on the first device, "
             "in the one Just me room", ok=ok, seen=seen, self_rooms=rooms,
             one_room=all(isinstance(r, list) and len(r) == 1 for r in rooms.values()) and len({json.dumps(r) for r in rooms.values()}) == 1)
    if not ok:
        ctx.step.fail("later_rooms:from_later_device_NOT", "the later device's file never opened on the first device",
                      [owner, new], r"add-device|rooms|room key|drive", seen=seen)


def stage_later_chat(ctx: Ctx) -> None:
    """A CHAT OPENED AFTER THE JOIN (CIRISServer#976): the person's later
    device comes to hold the chat, reads it and posts in it."""
    new, room = ctx.values.get("device_new"), ctx.values.get("room")
    if not new or not new.token or not room:
        ctx.step.fail("later_chat:no_device_NOT", "this stage follows add_device and a chat opened after it", [])
        return
    owner = ctx.values["device_owner"]
    peer = next(p for p in ctx.mesh.people if p.token and p is not owner and p is not new)
    wait = max(ctx.args.arrive_wait, 90)
    last: Dict[str, Any] = {}

    def readable() -> Optional[bool]:
        st, m = new.api("GET", f"/v1/chat/{room}/messages")
        ms = (m or {}).get("messages") or [] if isinstance(m, dict) else []
        last.update(status=st, listed=len(ms), readable=sum(1 for x in ms if isinstance(x, dict) and x.get("body")))
        return True if st == 200 and last["readable"] >= 1 else None
    t0 = time.monotonic()
    try:
        wait_for("the later device to read the chat opened after it joined", readable, wait, every=2)
        ok = True
    except MeshError:
        ok = False
    ctx.step("later_chat:reaches_later_device", proves="a chat opened after a device joined reaches that device, "
             "readable (CIRISServer#976)", ok=ok, seconds=round(time.monotonic() - t0, 1), seen=dict(last))
    if not ok:
        ctx.step.fail("later_chat:reaches_later_device_NOT", "the chat opened after the join never opened on the "
                      "device that had joined", [owner, new], r"add-device|rooms|room key", seen=dict(last))
        return
    words = f"from the later device {os.urandom(3).hex()}"
    ctx.values["later_words"] = words
    # 409 community.seating with Retry-After is "ask again" (CIRISServer#960):
    # a later device's key waits for its voice's room key from the person's
    # first device, and a client holds the act and retries.
    st, sent = 0, None
    t_post = time.monotonic()
    while time.monotonic() - t_post < wait:
        st, sent = new.api("POST", f"/v1/chat/{room}/messages", {"body": words})
        if not (st == 409 and isinstance(sent, dict) and sent.get("reason_id") == "community.seating"):
            break
        time.sleep(2)
    try:
        wait_for(f"{peer.name} to read the later device's message",
                 lambda: True if any(m.get("body") == words for m in peer.messages(room)) else None, wait, every=2)
        ok = True
    except MeshError:
        ok = False
    ctx.step("later_chat:posts", proves="the later device posts in that chat and the other person reads it",
             status=st, ok=ok)
    if not ok:
        ctx.step.fail("later_chat:posts_NOT", "the later device's message in the later chat was not read by the "
                      "other person", [new, peer], r"room|member|grant|key", status=st, answer=str(sent)[:200])


def stage_later_device_contact(ctx: Ctx) -> None:
    _later_device_contact(ctx, new_opens=False)


def stage_later_device_invites(ctx: Ctx) -> None:
    """The same order, but the LATER DEVICE opens the chat with the new
    contact (client dial 12-11 on 0.6.9: 409 invitee_has_no_binding_key,
    then NotReachableWithoutCode: the contact's node did not read the joined
    node as the person's and served it none of the contact's rows)."""
    _later_device_contact(ctx, new_opens=True)


def _later_device_contact(ctx: Ctx, new_opens: bool) -> None:
    """A CONTACT MADE ON THE LATER DEVICE (field 12-11). The person added a
    second device by the add-device code, then exchanged codes with a new
    contact FROM THAT DEVICE (the first device never adds them), and the new
    contact opened a chat with the person. 0.6.8: the later device holds no
    person key, so its contact add addressed none of the person's device rows
    to the contact (`device_rows_addressed` false), the contact's node could
    fetch no device of the person, and the chat answered 409
    membership.invitee_has_no_binding_key. The later device's announce also
    answered 409 although its binding was already announced."""
    owner, new = ctx.values.get("device_owner"), ctx.values.get("device_new")
    if not owner or not new or not new.token:
        ctx.step.fail("later_contact:no_device_NOT", "this stage follows add_device, which left no joined device", [])
        return
    peer = next(p for p in ctx.mesh.people if p.token and p is not owner and p is not new)
    wait = max(ctx.args.arrive_wait, 90)
    # The person states their name on their FIRST device (client dial 12-12:
    # the joined device showed "No name yet").
    person_name = f"Ada {os.urandom(2).hex()}"
    st_name, _ = owner.api("PUT", "/v1/self/name", {"display_name": person_name})
    ctx.step("later_contact:name_set", ok=st_name == 200, status=st_name,
             proves="the person states their name on their first device")
    for n in (new, peer):
        n.node_code()
        st, body = n.api("POST", "/v1/federation/announce", {})
        ctx.step(f"later_contact:announce:{n.name}", proves="the node is announced (a no-op where it already is)",
                 status=st, body=str(body)[:200])
        if st not in (200, 201):
            ctx.step.fail(f"later_contact:announce_NOT:{n.name}", "the announce was refused", [n], r"announce|owner|promote")
    codes: Dict[str, str] = {}
    for n in (new, peer):
        st, body = n.api("GET", "/v1/self/contact-code")
        code = (body or {}).get("code") if isinstance(body, dict) else None
        ctx.step(f"later_contact:own_code:{n.name}", status=st, has_code=bool(code),
                 proves="the node gives its person's contact code")
        if st != 200 or not code:
            ctx.step.fail(f"later_contact:own_code_NOT:{n.name}", "no contact code", [n], r"contact|code")
            return
        codes[n.name] = code
    for a, b in ((new, peer), (peer, new)):
        st, body = a.api("POST", "/v1/contacts", {"key_id": codes[b.name]})
        addressed = (body or {}).get("device_rows_addressed") if isinstance(body, dict) else None
        ctx.step(f"later_contact:add:{a.name}+{b.name}", proves="a person is added by their code, and this person's "
                 "device rows are addressed to them", status=st, device_rows_addressed=addressed,
                 reason=(body or {}).get("device_rows_not_addressed_reason") if isinstance(body, dict) else None)
        if st not in (200, 201) or not addressed:
            ctx.step.fail(f"later_contact:add_NOT:{a.name}+{b.name}", "the add must address this person's device "
                          "rows to the contact", [a], r"contact|addressed|pen|signing key", seen=str(body)[:300])
    t0 = time.monotonic()
    last: Dict[str, Any] = {}

    opener, invitee_person = (new, peer.person) if new_opens else (peer, owner.person)

    def invited() -> Optional[bool]:
        st, chat = opener.api("POST", "/v1/chat", {"key_id": invitee_person})
        last.update(status=st, reason=(chat or {}).get("reason_id") if isinstance(chat, dict) else None,
                    invitation=bool((chat or {}).get("invitation_id")) if isinstance(chat, dict) else False)
        return True if st in (200, 201) and last["invitation"] else None
    try:
        wait_for("the new contact's invitation to the person to leave", invited, wait, every=5)
        ok = True
    except MeshError:
        ok = False
    ctx.step("later_contact:invite", proves="the new contact opens a chat with the person and the invitation leaves",
             ok=ok, seconds=round(time.monotonic() - t0, 1), seen=dict(last))
    if not ok:
        ctx.step.fail("later_contact:invite_NOT", "the contact's chat with the person was refused",
                      [peer, new, owner], r"invitee_has_no_binding_key|fetch|person_rows|addressed", seen=dict(last))
        return
    st, chat = opener.api("POST", "/v1/chat", {"key_id": invitee_person})
    room = (chat or {}).get("community_id") if isinstance(chat, dict) else None
    if not room:
        ctx.step.fail("later_contact:room_NOT", "the chat names no room", [opener], r"chat", answer=str(chat)[:200])
        return
    # The invitee accepts on whichever of their devices lists it first.
    acceptor = None
    t1 = time.monotonic()
    candidates = (peer,) if new_opens else (new, owner)
    while acceptor is None and time.monotonic() - t1 < wait:
        acceptor = next((d for d in candidates if _invited(d, room)), None)
        if acceptor is None:
            time.sleep(2)
    if acceptor is None:
        ctx.step.fail("later_contact:invitation_listed_NOT", "the invitation never listed on a device of the person",
                      [peer, new, owner], r"invit|mailbox|claim")
        return
    st, body = acceptor.api("POST", f"/v1/self/invites/{room}/accept", {})
    ctx.step("later_contact:accept", proves="the person accepts the contact's chat", on=acceptor.name, status=st,
             body=str(body)[:160])
    if not _seating_or_ok(st, body):
        ctx.step.fail("later_contact:accept_NOT", "the person's accept was refused", [acceptor], r"invit|accept|seat")
        return
    # Messages every way: the contact, the person's first device, the later
    # device. Each of the three reads all three.
    said: Dict[str, str] = {}
    for n in (peer, owner, new):
        text = f"from {n.name} {os.urandom(3).hex()}"

        def sent() -> Optional[bool]:
            stx, _ = n.say(room, text)
            return True if stx in (200, 201) else None
        try:
            wait_for(f"{n.name} to post in the chat", sent, wait, every=3)
            said[n.name] = text
        except MeshError:
            ctx.step.fail(f"later_contact:post_NOT:{n.name}", f"{n.name} could not post in the chat", [n],
                          r"room|seat|member|signer")
    for reader in (peer, owner, new):
        for writer, text in said.items():
            try:
                wait_for(f"{reader.name} to read {writer}'s message", lambda: _reads(reader, room, text), wait, every=2)
                got = True
            except MeshError:
                got = False
            ctx.step(f"later_contact:reads:{reader.name}<{writer}", ok=got,
                     proves="every device of the person and the contact reads every message")
            if not got:
                ctx.step.fail(f"later_contact:reads_NOT:{reader.name}<{writer}", f"{reader.name} never read "
                              f"{writer}'s message", [reader], r"key_not_held|grant|not opened|room key")
    # The later device shows its person's name (set on the first device).
    seen_name: Dict[str, Any] = {}

    def named() -> Optional[bool]:
        stn, body = new.api("GET", "/v1/self/name")
        seen_name.update(status=stn, name=(body or {}).get("display_name") if isinstance(body, dict) else None)
        return True if seen_name["name"] == person_name else None
    try:
        wait_for("the later device to show its person's name", named, wait, every=3)
        ok = True
    except MeshError:
        ok = False
    ctx.step("later_contact:name_on_later_device", ok=ok and st_name == 200, seen=dict(seen_name),
             proves="a device added later shows the name its person stated on their first device")
    if not (ok and st_name == 200):
        ctx.step.fail("later_contact:name_on_later_device_NOT", "the later device does not show its person's name",
                      [new, owner], r"names:", seen=dict(seen_name))
    # Both devices of the person read the room as their pair chat with the
    # contact (the dial: is_pair_room false on the device that did not open it).
    for d in (owner, new):
        seen_pair: Dict[str, Any] = {}

        def paired() -> Optional[bool]:
            stc, body = d.api("GET", "/v1/contacts")
            rows = (body or {}).get("contacts") or [] if isinstance(body, dict) else []
            row = next((r for r in rows if r.get("fed_id") == peer.person), None)
            seen_pair.update(status=stc, listed=row is not None,
                             chat=(row or {}).get("chat_community_id"))
            return True if seen_pair["chat"] == room else None
        try:
            wait_for(f"{d.name} to read the room as its pair chat with the contact", paired, wait, every=3)
            ok = True
        except MeshError:
            ok = False
        ctx.step(f"later_contact:pair_room:{d.name}", ok=ok, seen=dict(seen_pair),
                 proves="each device of the person reads the room as the pair chat with that contact")
        if not ok:
            ctx.step.fail(f"later_contact:pair_room_NOT:{d.name}", f"{d.name} does not read the room as the pair "
                          "chat with the contact", [d], r"pair|contacts", seen=dict(seen_pair))


def stage_pending_invite(ctx: Ctx) -> None:
    """The contact invites the person and the invitation stays unanswered
    (CIRISServer#982's setup: it is pending when a device joins)."""
    a, b = _people(ctx, 2)
    st, chat = b.api("POST", "/v1/chat", {"key_id": a.person})
    room = (chat or {}).get("community_id") if isinstance(chat, dict) else None
    ok = st in (200, 201) and bool(room) and bool((chat or {}).get("invitation_id"))
    ctx.step("pending_invite:open", proves="the contact's invitation to the person leaves, and is not answered",
             status=st, room=room, ok=ok)
    if not ok:
        ctx.step.fail("pending_invite:open_NOT", "the contact could not invite the person", [b], r"chat|invit")
        return
    # Not `room`: add_device reads that as a chat the person already holds.
    ctx.values["pending_room"] = room
    try:
        wait_for(f"{a.name} to hold the invitation", lambda: _invited(a, room), max(ctx.args.arrive_wait, 90))
    except MeshError:
        ctx.step.fail("pending_invite:held_NOT", "the person's first device never listed the invitation", [a, b],
                      r"invit|mail")


def stage_pending_invite_reaches_later(ctx: Ctx) -> None:
    """AN INVITATION PENDING WHEN A DEVICE JOINS (CIRISServer#982): the
    inviter's node seals it again to the person's new device (persist
    `owed_by` InvitationSeal), so the new device lists it and can accept."""
    new, room = ctx.values.get("device_new"), ctx.values.get("pending_room")
    if not new or not new.token or not room:
        ctx.step.fail("pending_later:no_device_NOT", "this stage follows add_device and a pending invitation", [])
        return

    def listed() -> Tuple[bool, Any]:
        try:
            wait_for(f"{new.name} to list the pending invitation", lambda: _invited(new, room),
                     max(ctx.args.arrive_wait, 120), every=3)
            return True, "listed"
        except MeshError:
            return False, "not listed"
    # The person's first device passes the held invitation to the new one
    # (formal/held_invitation: the inviter's re-seal alone can reach the
    # node that cannot open it).
    ok, seen = listed()
    ctx.step("pending_later:listed", ok=ok, seen=seen,
             proves="an invitation pending when the device joined reaches that device (CIRISServer#982)")
    if not ok:
        ctx.step.fail("pending_later:listed_NOT", "the new device never listed the invitation that was pending when "
                      "it joined", [new], r"invit|owed|seal|catch-up|passed|did not open")
        return
    st, body = new.api("POST", f"/v1/self/invites/{room}/accept", {})
    ctx.step("pending_later:accept", status=st, proves="the new device accepts it")
    if not _seating_or_ok(st, body):
        ctx.step.fail("pending_later:accept_NOT", "the new device's accept was refused", [new], r"invit|accept|seat")


def stage_age_adult(ctx: Ctx) -> None:
    """A SELF-DECLARED ADULT READS BACK AS ONE (0.6.10; Eric 12-11: "self
    declared adult needs to work"), AND THE LOWEST OWN BAND WINS (Constitution
    rc24). No statement reads `unknown`; after `adult` it is `adult`; a later
    `16_17` becomes the read; `adult` stated again does not raise it."""
    a = _people(ctx, 1)[0]

    def band() -> Tuple[int, Any]:
        st, body = a.api("GET", "/v1/self/age")
        return st, (body or {}).get("band") if isinstance(body, dict) else body
    st0, b0 = band()
    st1, said = a.api("POST", "/v1/self/age", {"band": "adult"})
    got: Dict[str, Any] = {}

    def adult() -> Optional[bool]:
        got["read"] = band()
        return True if got["read"] == (200, "adult") else None
    try:
        wait_for("the owner's stated adult band to read back", adult, 30, every=1)
        ok = True
    except MeshError:
        ok = False
    ctx.step("age:adult_reads_back", ok=ok and (st0, b0) == (200, "unknown") and st1 == 200,
             before=[st0, b0], stated=st1, after=list(got.get("read") or []),
             proves="no statement reads unknown; a self-declared adult reads adult")
    if not (ok and (st0, b0) == (200, "unknown") and st1 == 200):
        ctx.step.fail("age:adult_reads_back_NOT", "the owner's own age read did not answer what they stated",
                      [a], r"self age|age_", before=[st0, b0], stated=str(said)[:200], after=str(got.get("read")))
        return
    st2, _ = a.api("POST", "/v1/self/age", {"band": "16_17"})

    def minor() -> Optional[bool]:
        got["later"] = band()
        return True if got["later"] == (200, "16_17") else None
    try:
        wait_for("a later statement to replace the adult one", minor, 30, every=1)
        ok = True
    except MeshError:
        ok = False
    ctx.step("age:lower_band_stands", ok=ok and st2 == 200, after=list(got.get("later") or []),
             proves="a lower band stated later is the read: the lowest own band wins")
    if not (ok and st2 == 200):
        ctx.step.fail("age:lower_band_stands_NOT", "a lower band stated after adult did not become the read",
                      [a], r"self age|age_", after=str(got.get("later")))
        return
    # ...and stating adult again never raises it (Constitution rc24).
    st3, _ = a.api("POST", "/v1/self/age", {"band": "adult"})
    time.sleep(3)
    again = band()
    ctx.step("age:adult_never_raises", ok=st3 == 200 and again == (200, "16_17"), after=list(again),
             proves="a later own adult statement does not undo a minor band")
    if not (st3 == 200 and again == (200, "16_17")):
        ctx.step.fail("age:adult_never_raises_NOT", "a later adult statement raised a stated minor band",
                      [a], r"self age|age_", after=str(again))


def stage_leave_room(ctx: Ctx) -> None:
    """A PERSON WHO LEFT IS TOLD SO (client dial 12-12). After a leave, a send
    and a read answer 404 `community.left`, at once and for good: never 409
    `community.seating` ("still being added"), which a client retries."""
    a, b = _people(ctx, 2)
    room = ctx.values.get("room")
    if not room:
        ctx.step.fail("leave:no_room_NOT", "this stage follows a chat both people are seated in", [])
        return
    try:
        wait_for(f"{b.name} to be seated before leaving",
                 lambda: True if b.api("GET", f"/v1/chat/{room}/messages")[0] == 200 else None, 90, every=2)
    except MeshError:
        ctx.step.fail("leave:seated_NOT", "the person was never seated in the room", [b], r"seat")
        return
    st, body = b.api("POST", f"/v1/communities/{room}/leave", {})
    ctx.step("leave:left", ok=st == 200, status=st, proves="the person leaves the room")
    if st != 200:
        ctx.step.fail("leave:left_NOT", "the leave was refused", [b], r"resign|leave", answer=str(body)[:200])
        return
    seen: List[Tuple[int, Any]] = []
    t0 = time.monotonic()
    final = False
    while time.monotonic() - t0 < 40:
        stp, post = b.api("POST", f"/v1/chat/{room}/messages", {"body": "after leaving"})
        reason = (post or {}).get("reason_id") if isinstance(post, dict) else None
        seen.append((stp, reason))
        if (stp, reason) == (404, "community.left"):
            final = True
            break
        time.sleep(2)
    seating = [x for x in seen if x[1] == "community.seating"]
    ctx.step("leave:send_says_left", ok=final and not seating, seen=seen[-4:], seconds=round(time.monotonic() - t0, 1),
             proves="a send after leaving answers 404 community.left, never community.seating")
    if not (final and not seating):
        ctx.step.fail("leave:send_says_left_NOT", "a send after leaving did not answer community.left",
                      [b], r"seating|left|resign", seen=seen[-6:])


def stage_roll_further_key(ctx: Ctx) -> None:
    """THE FIELD SHAPE, UPGRADED (persist 62.8.0, 12-12). A later device's
    room key written by 0.6.8/0.6.9 cosigned its placement as the VOICE,
    which is no proof of possession; on persist 62.8.0 nothing that key
    signed reads until the device holding it adds its own voice to the
    placement (`own_further_keys_prove_possession`). This stage rolls the
    mesh from the OLD binary it was built on to CIRIS_HARNESS_ROLL_TO: the
    other nodes first (the later device's message is then expected unread
    on them), the later device last (its message reads again everywhere
    with no further act, and every node posts and reads)."""
    new_bin = os.environ.get("CIRIS_HARNESS_ROLL_TO", "").strip()
    new, room, words = ctx.values.get("device_new"), ctx.values.get("room"), ctx.values.get("later_words")
    if not new_bin or not Path(new_bin).is_file() or not new or not room or not words:
        ctx.step.fail("roll_key:setup_NOT", "this stage follows later_chat and needs CIRIS_HARNESS_ROLL_TO", [], "")
        return
    owner = ctx.values["device_owner"]
    peer = next(p for p in ctx.mesh.people if p.token and p is not owner and p is not new)
    wait = max(ctx.args.arrive_wait, 120)

    def roll(n: Node) -> None:
        code = n.stop()
        n.binary = Path(new_bin).resolve()
        secs = n.start(health_timeout=ctx.args.ready_wait)
        if n.token and n.api("GET", "/v1/auth/me")[0] != 200:
            n.login()
        ctx.step(f"roll_key:rolled:{n.name}", exit_code=code, health_secs=secs,
                 proves="the node restarts on the NEW binary on the same home")

    def reads(n: Node, text: str) -> bool:
        return any(m.get("body") == text for m in n.messages(room))
    def mixed(label: str, writer: Node, readers: List[Node]) -> None:
        text = f"{label} from {writer.name} {os.urandom(3).hex()}"
        st, _ = writer.say(room, text, seating_wait=wait)
        for r in readers:
            try:
                wait_for(f"{r.name} to read {writer.name} ({label})", lambda r=r: True if reads(r, text) else None, wait, every=2)
                got = True
            except MeshError:
                got = False
            ctx.step(f"roll_key:{label}:{r.name}<{writer.name}", ok=got and st in (200, 201), status=st,
                     proves="a mixed-version mesh: an old node reads a new node's new messages and the reverse")
            if not (got and st in (200, 201)):
                ctx.step.fail(f"roll_key:{label}_NOT:{r.name}<{writer.name}", f"{r.name} never read {writer.name} "
                              f"in the mixed mesh ({label})", [r, writer], r"grant|key_not_held|not opened|signer")
    # Mixed versions (client ask 12-12): the person's FIRST device rolls
    # alone. The later device and the other person stay OLD.
    roll(owner)
    mixed("a_new", owner, [new, peer])   # old reads new, including the new grant fields
    mixed("c_old", peer, [owner])         # new reads an old person's first device
    roll(peer)
    # With the holder still on OLD, its further key has shown no possession:
    # on the NEW nodes what it signed is expected NOT to read. Recorded, not
    # judged (a NEW node that reads it means the old reading is still there).
    time.sleep(20)
    ctx.step("roll_key:before_holder", owner_reads=reads(owner, words), peer_reads=reads(peer, words),
             proves="while the holder runs OLD, its further key's message does not read on the NEW nodes")
    roll(new)
    t_holder = time.monotonic()
    for n in (owner, peer, new):
        try:
            wait_for(f"{n.name} to read the later device's earlier message again", lambda n=n: True if reads(n, words) else None,
                     wait, every=3)
            ok = True
        except MeshError:
            ok = False
        ctx.step(f"roll_key:reads_again:{n.name}", ok=ok, seconds_after_holder_roll=round(time.monotonic() - t_holder, 1),
                 proves="after the holder upgrades, what its further key signed reads on every node, with no other act")
        if not ok:
            ctx.step.fail(f"roll_key:reads_again_NOT:{n.name}", f"{n.name} does not read the later device's earlier "
                          "message after the upgrade", [n, new], r"possession|placement|key_not_held|not opened|proof")
    said: Dict[str, str] = {}
    for n in (peer, owner, new):
        text = f"after the roll from {n.name} {os.urandom(3).hex()}"
        st, _ = n.say(room, text, seating_wait=wait)
        if st in (200, 201):
            said[n.name] = text
        else:
            ctx.step.fail(f"roll_key:post_NOT:{n.name}", f"{n.name} could not post after the roll", [n], r"room|seat|signer",
                          status=st)
    for reader in (peer, owner, new):
        for writer, text in said.items():
            try:
                wait_for(f"{reader.name} to read {writer} after the roll", lambda: True if reads(reader, text) else None,
                         wait, every=2)
                got = True
            except MeshError:
                got = False
            ctx.step(f"roll_key:reads:{reader.name}<{writer}", ok=got)
            if not got:
                ctx.step.fail(f"roll_key:reads_NOT:{reader.name}<{writer}", f"{reader.name} never read {writer}'s "
                              "message after the roll", [reader], r"key_not_held|grant|not opened|possession")


def stage_announce_now(ctx: Ctx) -> None:
    """ANNOUNCE RIGHT AFTER THE CLAIM (agent 3.0.7 staged QA, 12-12): on a
    split home the owner reading answered no owner one second after a good
    claim, in 1 of 2 runs. Each person's node announces at once, then again
    after 5 s and 30 s if it was refused."""
    for n in ctx.mesh.people:
        if not n.token:
            continue
        seen = []
        for wait_s in (0, 5, 30):
            time.sleep(wait_s)
            st, body = n.api("POST", "/v1/federation/announce", {})
            seen.append((wait_s, st, str((body or {}).get("error") if isinstance(body, dict) else body)[:120]))
            if st in (200, 201):
                break
        ok = seen[0][1] in (200, 201)
        ctx.step(f"announce_now:{n.name}", ok=ok, seen=seen,
                 proves="a node announces at once after its claim")
        if not ok:
            ctx.step.fail(f"announce_now_NOT:{n.name}", f"{n.name} was refused its announce right after the claim",
                          [n], r"owner-bound|announce|by statement|owner reading", seen=seen)


def stage_later_invite(ctx: Ctx) -> None:
    """AN INVITATION ANSWERED ON THE LATER DEVICE (CIRISServer#976): another
    person opens a chat with the owner after the owner's second device
    joined. The second device lists the invitation (0.6.7 answered 403 there:
    it holds no person key of its own). The invitation itself does not reach
    it yet (#982, known red), so the first device accepts; the chat then
    reaches the later device, which can post in it."""
    owner, new = ctx.values.get("device_owner"), ctx.values.get("device_new")
    if not owner or not new or not new.token:
        ctx.step.fail("later_invite:no_device_NOT", "this stage follows add_device, which left no joined device", [])
        return
    peer = next(p for p in ctx.mesh.people if p.token and p is not owner and p is not new)
    wait = max(ctx.args.arrive_wait, 90)
    st, chat = peer.api("POST", "/v1/chat", {"key_id": owner.person})
    room = (chat or {}).get("community_id") if isinstance(chat, dict) else None
    ctx.step("later_invite:open", proves="the other person's invitation leaves", status=st, room=room,
             invitation_left=bool((chat or {}).get("invitation_id")) if isinstance(chat, dict) else False)
    if not room:
        ctx.step.fail("later_invite:open_NOT", "the other person could not open a chat with the owner", [peer],
                      r"chat|invit")
        return
    ctx.values["room"] = room
    st0, _first = new.api("GET", "/v1/self/invites")
    ctx.step("later_invite:inbox_answers", ok=st0 == 200, status=st0,
             proves="the later device's invitation list answers (0.6.7: 403, it holds no person key of its own)")
    if st0 != 200:
        ctx.step.fail("later_invite:inbox_answers_NOT", "the later device's invitation list is refused", [new],
                      r"invit|membership|signer")
        return

    def listed() -> Tuple[bool, Any]:
        try:
            wait_for("the later device to hold the invitation", lambda: _invited(new, room), wait)
            return True, "listed"
        except MeshError:
            return False, new.api("GET", "/v1/self/invites")[0]
    # 0.6.10 (CIRISServer#982, formal/held_invitation): the person's devices
    # pass a held invitation to each other, so the later device lists it.
    on_later, seen982 = listed()
    ctx.step("later_invite:listed_on_later_device", ok=on_later, seen=str(seen982)[:120],
             proves="an invitation reaches the person's later device too (CIRISServer#982)")
    if not on_later:
        ctx.step.fail("later_invite:listed_on_later_device_NOT", "the invitation never listed on the later device",
                      [new, owner, peer], r"invit|catch-up|passed|held")
    answerer = new if on_later else owner
    try:
        wait_for(f"{answerer.name} to hold the invitation", lambda: _invited(answerer, room), wait)
    except MeshError:
        ctx.step.fail("later_invite:listed_NOT", "the invitation never listed on the person's device", [answerer, peer],
                      r"invit|membership|signer")
        return
    st, body = answerer.api("POST", f"/v1/self/invites/{room}/accept", {})
    ctx.step("later_invite:accept", proves="the person accepts on one device", by=answerer.name, status=st,
             body=str(body)[:160])
    if st not in (200, 201, 202):
        ctx.step.fail("later_invite:accept_NOT", "the invitation could not be accepted", [answerer],
                      r"invit|accept|room|signer")
        return
    other = owner if answerer is new else new
    _seated(ctx, "later_invite", room, [peer, answerer], wait)
    text = f"{peer.name} after the accept {os.urandom(3).hex()}"
    deliver(ctx, peer, answerer, room, text, wait, label=":later_invite")
    last: Dict[str, Any] = {}

    def on_other() -> Optional[bool]:
        st, m = other.api("GET", f"/v1/chat/{room}/messages")
        ms = (m or {}).get("messages") or [] if isinstance(m, dict) else []
        last.update(status=st, listed=len(ms), readable=sum(1 for x in ms if isinstance(x, dict) and x.get("body")))
        return True if st == 200 and last["readable"] >= 1 else None
    t0 = time.monotonic()
    try:
        wait_for("the person's other device to hold the chat accepted on one device", on_other, wait, every=2)
        ok = True
    except MeshError:
        ok = False
    ctx.step("later_invite:reaches_other_device", proves="a chat accepted on one device reaches the person's other "
             "device, readable", ok=ok, other=other.name, seconds=round(time.monotonic() - t0, 1), seen=dict(last))
    if not ok:
        ctx.step.fail("later_invite:reaches_other_device_NOT", "the chat accepted on one device never opened on the "
                      "person's other device", [owner, new], r"add-device|rooms|room key", seen=dict(last))
        return
    deliver(ctx, other, peer, room, f"{other.name} from the other device {os.urandom(3).hex()}", wait,
            label=":later_invite_other")


def stage_add_device(ctx: Ctx) -> None:
    """A NEW DEVICE JOINS BY THE CODE ALONE: the owner opens "add a device";
    an unclaimed first-run node with no bootstrap is given the code; the
    owner sees the request with the same digits the new device shows, and
    confirms; the new device ends seated."""
    owner = next(n for n in ctx.mesh.people if n.token)
    new = next(n for n in ctx.mesh.nodes.values() if not n.token)
    wait = min(ctx.args.arrive_wait, 90)
    ctx.step("add_device:isolated", proves="neither node bootstraps to the other",
             owner=owner.dial or "none", new=new.dial or "none", new_first_run=new.setup_status().get("is_first_run"))
    st, opened = owner.api("POST", "/v1/self/add-device", {})
    code = (opened or {}).get("code") if isinstance(opened, dict) else None
    ctx.step("add_device:open", proves="the owner opens the window and is given a code", status=st,
             window_secs=(opened or {}).get("window_secs") if isinstance(opened, dict) else None, has_code=bool(code))
    if st != 200 or not code:
        ctx.step.fail("add_device:open_NOT", "the owner's window did not open", [owner], r"add.device")
        raise MeshError(f"no code: {opened}")
    st, asked = new.api("POST", "/v1/setup/add-device", {"code": code, "label": "harness phone", "device_class": "phone"},
                        token=None)
    ctx.step("add_device:ask", proves="the new device asks to join, by the code only", status=st,
             via=(asked or {}).get("via") if isinstance(asked, dict) else None)
    if st != 202:
        ctx.step.fail("add_device:ask_NOT", "the new device's request was not taken", [new], r"add.device", seen=str(asked)[:300])
        raise MeshError(f"join {st}: {asked}")

    def held() -> Optional[Dict[str, Any]]:
        st, l = owner.api("GET", "/v1/self/add-device")
        return next((r for r in (l or {}).get("requests", []) if r.get("state") == "held"), None) if st == 200 else None

    def shows() -> Optional[Dict[str, Any]]:
        st, s = new.api("GET", "/v1/setup/add-device", token=None)
        if st == 200 and isinstance(s, dict) and s.get("state") in ("failed", "denied", "expired"):
            raise MeshError(f"the new device's join ended: {s}")
        return s if st == 200 and isinstance(s, dict) and s.get("digits") else None

    t0 = time.monotonic()
    try:
        h = wait_for("the owner to hold the request", held, wait, every=1)
        s = wait_for("the new device to show its code", shows, 30, every=1)
    except MeshError as e:
        ctx.step.fail("add_device:held_NOT", "the request never reached the owner's node (the code's address was "
                      "not dialled, or the dial did not open)", [owner, new], r"add.device|dial|code|link",
                      error=str(e)[:400], new_state=new.api("GET", "/v1/setup/add-device", token=None)[1])
        raise
    same = h.get("digits") == s.get("digits")
    ctx.step("add_device:held", proves="the request crossed with no mesh in common, and both ends show the same digits",
             secs=round(time.monotonic() - t0, 1), same_digits=same)
    if not same:
        ctx.step.fail("add_device:digits_NOT", "the two ends show different digits", [owner, new], r"add.device")
    st, conf = owner.api("POST", f"/v1/self/add-device/{h['link']}/confirm", {})
    ctx.step("add_device:confirm", proves="the owner confirms", status=st, answer=str(conf)[:200])
    if st != 200:
        ctx.step.fail("add_device:confirm_NOT", "the owner's confirm was refused", [owner], r"add.device|pen|sign")
        raise MeshError(f"confirm {st}: {conf}")

    def seated() -> Optional[Dict[str, Any]]:
        st, s = new.api("GET", "/v1/setup/add-device", token=None)
        if st == 200 and isinstance(s, dict) and s.get("state") in ("failed", "denied", "expired"):
            raise MeshError(f"the new device's join ended: {s}")
        return s if st == 200 and isinstance(s, dict) and s.get("state") == "seated" else None

    try:
        s = wait_for("the new device to be seated", seated, wait, every=1)
        ctx.step("add_device:seated", proves="the new device is seated as the person's", state=s.get("state"),
                 session=s.get("session"))
    except MeshError as e:
        ctx.step.fail("add_device:seated_NOT", "the new device never ended seated", [owner, new],
                      r"add.device|seat|voice", error=str(e)[:400])
        return
    # The NEW device is the person's ON ITSELF, and stays so: it names its
    # owner, and an owner session on it reads contacts (Client 12-06: seated at
    # the owner, unowned on itself, every owner route 403).
    pickup = (asked or {}).get("session_pickup") if isinstance(asked, dict) else None
    st, sess = new.api("POST", "/v1/setup/add-device/session", {"pickup": pickup}, token=None)
    token = (sess or {}).get("access_token") if isinstance(sess, dict) else None
    ctx.step("add_device:session", proves="the new device hands the app its owner session, once", status=st,
             has_token=bool(token), node_owner=s.get("node_owner"))
    if token:
        new.token = token
    ctx.values["device_owner"], ctx.values["device_new"] = owner, new
    owner_person = owner.person
    seen: Dict[str, Any] = {}

    def owned_here() -> bool:
        st, o = new.api("GET", "/v1/setup/owned-nodes", token=None)
        seen["owned"] = (st, o)
        return st == 200 and isinstance(o, dict) and o.get("owner") == owner_person
    held_for = 0
    try:
        wait_for("the new device to name its owner", lambda: True if owned_here() else None, 30, every=1)
        # ...and still does after the rows that follow the seat have arrived.
        t1 = time.monotonic()
        while time.monotonic() - t1 < 40:
            if not owned_here():
                break
            held_for = round(time.monotonic() - t1)
            time.sleep(4)
    except MeshError:
        pass
    contacts_st, contacts = new.api("GET", "/v1/contacts") if token else (0, None)
    ok = owned_here() and contacts_st == 200
    # An owner who already has a contact and a chat: the new device must come
    # to show that contact and open that chat (CIRISServer#942).
    room = ctx.values.get("room")
    others = [p for p in ctx.mesh.people if p.token and p is not owner and p is not new]
    if room and others and token:
        peer = others[0]
        # `second_away` stops the contact's node. Its messages' keys reach
        # the new device anyway: the owner's first device holds them and
        # forwards them to the person's own new key (0.6.9). Before, only
        # the contact granted them (CC 4.4.3.22, the minter's work list), so
        # a device added while the contact was away read only the owner's
        # messages until the contact came back.
        peer_up = getattr(peer, "proc", None) is not None
        want_readable = 2

        last: Dict[str, Any] = {}

        def contact_listed() -> Tuple[bool, Any]:
            def has() -> Optional[Dict[str, Any]]:
                st1, c = new.api("GET", "/v1/contacts")
                st2, o = new.api("GET", "/v1/setup/owned-nodes", token=None)
                n = len((o or {}).get("nodes") or []) if isinstance(o, dict) else 0
                last.update(contacts=st1, listed=peer.person in json.dumps(c), owned_nodes=n)
                return dict(last) if last["listed"] and n >= 2 else None
            try:
                return True, wait_for("the new device to show the owner's contact and both nodes", has, 90, every=3)
            except MeshError:
                return False, dict(last)
        ok, seen942 = contact_listed()
        ctx.step("add_device:contact_listed", proves="the new device lists the owner's contact and both nodes "
                 "(CIRISServer#942)", ok=ok, seen=seen942)
        if not ok:
            ctx.step.fail("add_device:contact_listed_NOT", "the new device does not list the owner's contact",
                          [owner, new], r"addressed|not_recipient|NoAuthorStatement|owner reading|contacts:",
                          seen=seen942)

        def chat_opens() -> Tuple[bool, Any]:
            def has() -> Optional[int]:
                st2, m = new.api("GET", f"/v1/chat/{room}/messages")
                last["messages"] = st2
                if st2 == 200 and isinstance(m, dict):
                    ms = m.get("messages") or []
                    last["listed"] = len(ms)
                    # Readable = a body in clear (history needs the room's
                    # earlier epoch keys: CIRISEdge#1085).
                    last["readable"] = sum(1 for x in ms if isinstance(x, dict) and x.get("body"))
                return st2 if st2 == 200 else None
            try:
                wait_for("the new device to open the owner's existing chat", has, 60, every=3)
            except MeshError:
                return False, dict(last)
            # And to READ what was said before it joined (CIRISEdge#1085).
            try:
                wait_for("the new device to read the chat's earlier messages",
                         lambda: True if (has() and last.get("readable", 0) >= want_readable) else None, 90, every=3)
                return True, dict(last)
            except MeshError:
                return False, dict(last)
        ok, seen949 = chat_opens()
        ctx.step("add_device:existing_chat", proves="the new device opens the owner's existing chat and reads "
                 "the messages sent before it joined (CIRISServer#949)", ok=ok, seen=seen949)
        if not ok:
            ctx.step.fail("add_device:existing_chat_NOT", "the new device did not open, or could not read, the "
                          "owner's existing chat", [owner, new], r"room|member|grant|key", seen=seen949)

        # CIRISServer#951: the new device posts in that room, and the owner's
        # first node and the contact read it.
        words = f"from the new device {os.urandom(3).hex()}"
        st, sent = new.api("POST", f"/v1/chat/{room}/messages", {"body": words})
        ctx.step("add_device:posts", proves="the new device posts in the person's existing room (CIRISServer#951)",
                 status=st, answer=str(sent)[:200] if st >= 300 else None)
        if st >= 300:
            ctx.step.fail("add_device:posts_NOT", "the new device could not post in the existing room",
                          [new], r"author_signer|pen|room", status=st)
        else:
            for reader in ((owner, peer) if peer_up else (owner,)):
                try:
                    wait_for(f"{reader.name} to read the new device's message", lambda r=reader: next(
                        (m for m in r.messages(room) if m.get("body") == words), None), ctx.args.arrive_wait)
                    ctx.step(f"add_device:post_read:{reader.name}", proves="the new device's message opens on "
                             "another node of the room")
                except MeshError as e:
                    ctx.step.fail(f"add_device:post_read_NOT:{reader.name}", "the new device's message never "
                                  "opened on another node of the room", [new, reader], r"grant|key|room",
                                  error=str(e)[:300])
        # PROBE (#949): the owner's first device invites its own person into
        # the existing room; the new device accepts.
        if os.environ.get("HARNESS_PROBE_SELF_INVITE") == "1":
            st, inv = owner.api("POST", f"/v1/communities/{room}/invites", {"key_id": owner.person})
            ctx.step("probe:self_invite", status=st, answer=str(inv)[:300])
            try:
                wait_for("the new device to hold the invitation", lambda: _invited(new, room), 30, every=1)
                st2, acc = new.api("POST", f"/v1/self/invites/{room}/accept", {})
                ctx.step("probe:accept", status=st2, answer=str(acc)[:300])
                got = wait_for("the chat to open on the new device",
                               lambda: (lambda r: r if r[0] == 200 else None)(new.api("GET", f"/v1/chat/{room}/messages")), 60, every=2)
                ctx.step("probe:opened", status=got[0], n=len((got[1] or {}).get("messages", [])) if isinstance(got[1], dict) else None)
            except MeshError as e:
                ctx.step("probe:NOT", error=str(e)[:300])
    ctx.step("add_device:owned_on_itself", proves="the new device names the person as its owner for 40 s after the "
             "seat, and its owner session reads contacts", owned=str(seen.get("owned"))[:300], held_secs=held_for,
             contacts_status=contacts_st)
    if not ok:
        ctx.step.fail("add_device:owned_on_itself_NOT", "the new device is seated at the owner but unowned on itself",
                      [new], r"owner reading|NoAuthorStatement|owner.s pen|owner_gate|now the person", contacts=str(contacts)[:200])


def stage_call_open_join(ctx: Ctx) -> None:
    """A call opened WITHOUT a ring is joined by the next member who presses
    call: one call id in the room, both listed."""
    a, b = _people(ctx, 2)
    room = ctx.values.get("room")
    wait = min(ctx.args.arrive_wait, 60)
    st, joined = a.api("POST", f"/v1/chat/{room}/call", {"alert": "open", "video": False})
    call_id = (joined or {}).get("call_id") if isinstance(joined, dict) else None
    ctx.step("call_open:open", proves="A opens a call with no ring", status=st, call_id=call_id)
    try:
        def b_holds() -> Optional[Any]:
            st, t = b.api("GET", f"/v1/chat/{room}/messages")
            return True if st == 200 and "chat:call:v1" in json.dumps(t) else None
        wait_for(f"{b.name} to hold the call row", b_holds, wait, every=1)
    except MeshError:
        ctx.step.fail("call_open:row_NOT", "B never held A's call row", [a, b], r"call|row")
    st2, bj = b.api("POST", f"/v1/chat/{room}/call", {"video": False})
    same = st2 == 200 and (bj or {}).get("call_id") == call_id
    ctx.step("call_open:join", proves="B's call lands in A's call (one call id in the room)", status=st2,
             same_call=same, b_call_id=(bj or {}).get("call_id") if isinstance(bj, dict) else None)
    if not same:
        ctx.step.fail("call_open:join_NOT", "a member pressing call while one is live must join it, not "
                      "open a second", [a, b], r"call|join")
    else:
        try:
            wait_for("A to see two attendees", lambda: (lambda s: s if len((((s or {}).get("joined") or {})
                     .get("attendees")) or []) >= 2 else None)(a.api("GET", f"/v1/chat/{room}/call")[1]), wait, every=1)
            ctx.step("call_open:both_in", proves="A's call lists both")
        except MeshError:
            ctx.step.fail("call_open:both_in_NOT", "A's call never listed B", [a, b], r"call|leg|join")
    for n in (b, a):
        n.api("DELETE", f"/v1/chat/{room}/call")
    time.sleep(2)


def stage_share(ctx: Ctx) -> None:
    """A SCREEN SHARE'S EVENTS reach the other member: in a live call A
    starts a share; B's call socket carries `stream_added` (kind share) and
    `share_started`; A stops; B's socket carries `stream_ended` and
    `share_stopped`; stopping again is done, not a conflict."""
    a, b = _people(ctx, 2)
    room = ctx.values.get("room")
    wait = min(ctx.args.arrive_wait, 60)
    if not room:
        raise MeshError("the share stage follows a chat stage (it needs the room)")
    st, joined = a.api("POST", f"/v1/chat/{room}/call", {"alert": "ring", "video": True})
    try:
        wait_for(f"{b.name} to hear the ring", lambda: _ringing(b, room), wait, every=1)
    except MeshError:
        ctx.step.fail("share:ring_NOT", "B never heard A's ring", [a, b], r"ring|call")
    st2, bj = b.api("POST", f"/v1/chat/{room}/call", {"video": True})
    same = st == 200 and st2 == 200 and (bj or {}).get("call_id") == (joined or {}).get("call_id")
    ctx.step("share:call", proves="A and B are in one call", a=st, b=st2, same_call=same)
    if not same:
        ctx.step.fail("share:call_NOT", "the two must be in one call", [a, b], r"call|join")
        raise MeshError("no call to share in")
    wsb = WebSocket(b.url, f"/v1/chat/{room}/call/frames", b.token)
    wsa = WebSocket(a.url, f"/v1/chat/{room}/call/frames", a.token)
    try:
        wait_for("A to see two attendees", lambda: (lambda s: s if len((((s or {}).get("joined") or {})
                 .get("attendees")) or []) >= 2 else None)(a.api("GET", f"/v1/chat/{room}/call")[1]), wait, every=1)
        st, sh = a.api("POST", f"/v1/chat/{room}/call/share", {})
        sid = (sh or {}).get("stream_id") if isinstance(sh, dict) else None
        ctx.step("share:start", proves="A's node publishes a share stream", status=st, stream_id=sid)
        if st != 200 or not sid:
            ctx.step.fail("share:start_NOT", "POST …/call/share must answer the share's stream id", [a], r"share|call")
            raise MeshError(f"no share: {sh}")
        got: Dict[str, Any] = {}

        def want_start(e: Dict[str, Any]) -> bool:
            if e.get("stream_id") == sid and e.get("type") in ("stream_added", "share_started"):
                got[e["type"]] = e
            return "stream_added" in got and "share_started" in got

        _, seen = _events(wsb, want_start, wait)
        ok = ("stream_added" in got and got["stream_added"].get("kind") == "share" and "share_started" in got)
        ctx.step("share:seen_started", proves="B's call socket carries stream_added (kind share) and "
                 "share_started for A's share, by its full stream id", stream_added=got.get("stream_added"),
                 share_started=got.get("share_started"), seen=seen[-12:])
        if not ok:
            ctx.step.fail("share:seen_started_NOT", "the viewer's socket never carried the share's start events",
                          [a, b], r"share|track|stream|call")
        st, stop = a.api("DELETE", f"/v1/chat/{room}/call/share")
        ctx.step("share:stop", proves="A stops the share", status=st, answer=stop)
        got2: Dict[str, Any] = {}

        def want_stop(e: Dict[str, Any]) -> bool:
            if e.get("stream_id") == sid and e.get("type") in ("stream_ended", "share_stopped"):
                got2[e["type"]] = e
            return "stream_ended" in got2 and "share_stopped" in got2

        _, seen = _events(wsb, want_stop, wait)
        if "stream_ended" in got2 and "share_stopped" in got2:
            ctx.step("share:seen_stopped", proves="B's call socket carries stream_ended and share_stopped",
                     stream_ended=got2.get("stream_ended"), seen=seen[-12:])
        else:
            ctx.step.fail("share:seen_stopped_NOT", "the viewer's socket never carried the share's end events",
                          [a, b], r"share|track|stream|call", got=list(got2), seen=seen[-12:])
        st, again = a.api("DELETE", f"/v1/chat/{room}/call/share")
        ok = st == 200 and isinstance(again, dict) and again.get("already_stopped") is True
        ctx.step("share:stop_again", proves="stopping a share that already ended is done, not a conflict",
                 status=st, answer=again)
        if not ok:
            ctx.step.fail("share:stop_again_NOT", "a second stop must answer 200 already_stopped", [a], r"share")
    finally:
        for w in (wsa, wsb):
            try:
                w.close()
            except Exception:  # noqa: BLE001
                pass
        for n in (b, a):
            n.api("DELETE", f"/v1/chat/{room}/call")


def stage_codes_restart(ctx: Ctx) -> None:
    """A RESTARTED node is reachable again with nobody inviting anybody: B
    stops and starts; B's node re-dials its contacts' codes at boot; the two
    are linked again; a message A sends afterwards opens on B, and one back."""
    a, b = _people(ctx, 2)
    wait = ctx.args.arrive_wait
    room = ctx.values.get("room")
    if not room:
        raise MeshError("the restart stage follows codes_chat (it needs the pair room)")
    b.stop()
    try:
        wait_for(f"{a.name} to lose its link to {b.name}", lambda: (not _linked_to(a, b)) or None, 60)
        lost = True
    except MeshError:
        lost = False
    ctx.step("codes_restart:down", proves="B's node is stopped", a_lost_the_link=lost)
    secs = b.start(health_timeout=ctx.args.ready_wait)
    b.login()
    ctx.step("codes_restart:up", proves="B's node is back on the same home, with an owner session", secs=secs)
    for x, y in ((b, a), (a, b)):
        t0 = time.monotonic()
        try:
            wait_for(f"{x.name} to be linked to {y.name}'s node again", lambda x=x, y=y: _linked_to(x, y), wait)
            ctx.step(f"codes_restart:linked:{x.name}->{y.name}", proves="the link is back with no invitation and "
                     "no client act: the restarted node dialled its contact's code", secs=round(time.monotonic() - t0, 1))
        except MeshError:
            ctx.step.fail(f"codes_restart:linked_NOT:{x.name}->{y.name}", "after a restart the two nodes never "
                          "linked again", [a, b], r"contact|dial|re-dial|link|code")
            raise
    for src, dst in ((a, b), (b, a)):
        deliver(ctx, src, dst, room, f"{src.name} to {dst.name} after the restart {os.urandom(3).hex()}", wait,
                label=":after_restart")


def _room_count(n: Node, room: str) -> Optional[int]:
    """The member count this node reads for `room`, with NO inbox read: the
    node's own mail loop has to do the seating."""
    st, row = n.api("GET", f"/v1/communities/{room}")
    if st != 200:
        return None
    row = row if isinstance(row, dict) and row.get("community_id") else (row or {}).get("data", {})
    return row.get("member_count")


def _seats_unaided(ctx: Ctx, tag: str, room: str, a: Node, b: Node, wait: float) -> None:
    """Both nodes read two members, and nobody reads an inbox for them (a
    phone whose app is in the background has no client asking)."""
    for n in (a, b):
        t0 = time.monotonic()
        try:
            wait_for(f"{n.name} to read 2 members", lambda n=n: _room_count(n, room) == 2 or None, wait)
            ctx.step(f"{tag}:seated:{n.name}", proves="this node reads the room with 2 members, with no client "
                     "reading its inbox", secs=round(time.monotonic() - t0, 1))
        except MeshError:
            st, body = n.api("GET", f"/v1/communities/{room}")
            ctx.step.fail(f"{tag}:seated_NOT:{n.name}", "the invitee accepted and was never seated", [a, b],
                          r"held|invit|accept|propos|widening|seat|mail|deliver|did not leave",
                          status=st, seen=str(body)[:200], pending=str(a.api("GET", f"/v1/chat/{room}/pending"))[:300])
            raise


def _found(ctx: Ctx, tag: str, a: Node, name: str) -> str:
    st, made = a.api("POST", "/v1/communities", {"name": name, "private": True})
    room = (made or {}).get("community_id") if isinstance(made, dict) else None
    if st not in (200, 201) or not room:
        ctx.step.fail(f"{tag}:found_NOT", "the room was not founded", [a], r"communit|room|found", seen=str(made)[:300])
        raise MeshError(f"no room: {made}")
    ctx.step(f"{tag}:found", proves="A founds a private room", room=room)
    return room


def stage_invite_restart(ctx: Ctx) -> None:
    """CIRISServer#962, from the field (2026-12-08): a founder's app was
    killed by the phone after it invited; the invitee accepted and was never
    seated.

    Leg 1, the acceptance arrives while the founder is down: A founds and
    invites; B holds the invitation; A is SIGKILLed; B accepts; A starts
    again. Leg 2, the invitation itself is held: B is down when A invites; A
    is SIGKILLed; B starts, then A. In both, B is seated with nobody reading
    an inbox for either node, and a message crosses each way."""
    a, b = _people(ctx, 2)
    wait = ctx.args.arrive_wait

    # Leg 1.
    room = _found(ctx, "invite_restart:1", a, "accepted while the founder is down")
    st, body = a.api("POST", f"/v1/communities/{room}/members", {"key_id": b.person})
    ctx.step("invite_restart:1:invite", proves="the invitation is sent", status=st, body=str(body)[:200])
    if st not in (200, 201, 202):
        raise MeshError(f"invite {st}: {body}")
    wait_for(f"{b.name} to hold the invitation", lambda: _invited(b, room), wait)
    a.kill()
    ctx.step("invite_restart:1:founder_killed", proves="A's node is gone with no stop (SIGKILL)")
    if os.environ.get("INVITE_RESTART_WAIT_LINK_LOSS"):
        try:
            wait_for(f"{b.name} to lose its link to {a.name}", lambda: (not _linked_to(b, a)) or None, 90)
            ctx.step("invite_restart:1:link_lost", proves="B's node has noticed the founder is gone")
        except MeshError:
            ctx.step("invite_restart:1:link_not_lost", proves="B's node still lists a link to the dead founder after 90 s")
    st, body = b.api("POST", f"/v1/self/invites/{room}/accept", {})
    ctx.step("invite_restart:1:accept", proves="B accepts while the founder is down", status=st, body=str(body)[:160])
    if st not in (200, 201, 202):
        ctx.step.fail("invite_restart:1:accept_NOT", "the acceptance was refused while the founder was down",
                      [b], r"accept|invit|room")
        raise MeshError(f"accept {st}: {body}")
    st, body = b.api("GET", f"/v1/communities/{room}")
    if _seating_or_ok(st, body):
        ctx.step("invite_restart:1:invitee_waits", proves="while the founder is down the invitee's node says "
                 "the seat is pending (retryable), not that the room is gone", status=st,
                 reason=(body or {}).get("reason_id") if isinstance(body, dict) else None)
    else:
        ctx.step.fail("invite_restart:1:invitee_waits_NOT", "the invitee's node must answer the retryable 409 "
                      "community.seating while its seat is pending", [b], r"seating|not_found|room", status=st,
                      seen=str(body)[:200])
    time.sleep(5)
    secs = a.start(health_timeout=ctx.args.ready_wait)
    a.login()
    ctx.step("invite_restart:1:founder_back", proves="A's node is back on the same home", secs=secs)
    _seats_unaided(ctx, "invite_restart:1", room, a, b, wait)
    for src, dst in ((b, a), (a, b)):
        deliver(ctx, src, dst, room, f"{src.name} to {dst.name} after the kill {os.urandom(3).hex()}", wait,
                label=":invite_restart:1")

    # Leg 2.
    room = _found(ctx, "invite_restart:2", a, "invited while the invitee is down")
    b.stop()
    try:
        wait_for(f"{a.name} to lose its link to {b.name}", lambda: (not _linked_to(a, b)) or None, 60)
    except MeshError:
        pass
    st, body = a.api("POST", f"/v1/communities/{room}/members", {"key_id": b.person})
    ctx.step("invite_restart:2:invite", proves="the invitation is taken while the invitee is unreachable",
             status=st, body=str(body)[:240])
    if st not in (200, 201, 202):
        ctx.step.fail("invite_restart:2:invite_NOT", "an invitation to an unreachable person was refused", [a],
                      r"invit|held|did not leave|route")
        raise MeshError(f"invite {st}: {body}")
    time.sleep(5)
    a.kill()
    ctx.step("invite_restart:2:founder_killed", proves="A's node is gone with the invitation still held")
    b.start(health_timeout=ctx.args.ready_wait)
    b.login()
    secs = a.start(health_timeout=ctx.args.ready_wait)
    a.login()
    ctx.step("invite_restart:2:both_back", proves="both nodes are up again", secs=secs)
    t0 = time.monotonic()
    try:
        wait_for(f"{b.name} to hold the invitation", lambda: _invited(b, room), wait)
        ctx.step("invite_restart:2:delivered", proves="the held invitation reaches the invitee after the founder's "
                 "restart, with nobody sending it again", secs=round(time.monotonic() - t0, 1))
    except MeshError:
        ctx.step.fail("invite_restart:2:delivered_NOT", "an invitation held when the founder was killed never "
                      "reached the invitee after both nodes came back", [a, b],
                      r"held|invit|did not leave|mail|deliver|route|dial")
        raise
    st, body = b.api("POST", f"/v1/self/invites/{room}/accept", {})
    ctx.step("invite_restart:2:accept", status=st, body=str(body)[:160])
    if st not in (200, 201, 202):
        raise MeshError(f"accept {st}: {body}")
    _seats_unaided(ctx, "invite_restart:2", room, a, b, wait)
    for src, dst in ((b, a), (a, b)):
        deliver(ctx, src, dst, room, f"{src.name} to {dst.name} in the held room {os.urandom(3).hex()}", wait,
                label=":invite_restart:2")


def _opens_at(dst: Node, room: str, texts: List[str], deadline: float) -> Dict[str, float]:
    """When each of `texts` first opens on `dst` (monotonic), polling twice a
    second until all have or `deadline` passes."""
    seen: Dict[str, float] = {}
    while len(seen) < len(texts) and time.monotonic() < deadline:
        bodies = {m.get("body") for m in dst.messages(room)}
        now = time.monotonic()
        for t in texts:
            if t in bodies and t not in seen:
                seen[t] = now
        if len(seen) < len(texts):
            time.sleep(0.5)
    return seen


# A client polls a chat every 5 s, one request at a time: an answer slower
# than this stalls the screen.
READ_BOUND_S = 3.0


def stage_link_flap(ctx: Ctx) -> None:
    """CIRISServer#961, from the field (2026-12-08): messages reached one
    phone minutes late while its link dropped and re-formed every minute or
    two. B's one link to the mesh is cut for a while, again and again
    (`pair-hidden-droppable`); A keeps sending through each cut and B sends
    once from inside it. Every message opens on the other side within
    `FLAP_BOUND_S` (default 45) of the link's return, and none is lost.

    The bound is edge's, not a target: after a link returns, the rows written
    during the cut cross at the next re-ask (`reask_max_interval_ms`, 30 s on
    a person's node), so the measured wait is anywhere from 3 s to about 37 s
    (four cuts, 2026-12-09). CIRISEdge#1114 asks for the exchange at link-up;
    when that lands this default comes down."""
    a, b = _people(ctx, 2)
    room = ctx.values.get("room")
    if not room:
        raise MeshError("the link_flap stage follows codes_chat (it needs the pair room)")
    px = (ctx.mesh.proxies.get(b.name) or [None])[0]
    if px is None:
        raise MeshError(f"{b.name} has no droppable link in this topology (use pair-hidden-droppable)")
    bound = float(os.environ.get("FLAP_BOUND_S", "45"))
    holds = [float(x) for x in os.environ.get("FLAP_HOLDS_S", "10,20,30,45").split(",")]

    # Baseline: the link is up.
    base: List[float] = []
    for i in range(3):
        text = f"baseline {i} {os.urandom(3).hex()}"
        st, body = a.say(room, text)
        t0 = time.monotonic()
        if st >= 300:
            ctx.step.fail("link_flap:baseline_send_NOT", "the sender's node refused a message on a live link",
                          [a], r"chat|room|send", status=st, seen=str(body)[:200])
            raise MeshError(f"baseline send {st}")
        got = _opens_at(b, room, [text], t0 + ctx.args.arrive_wait)
        if text not in got:
            ctx.step.fail("link_flap:baseline_NOT", "a message on a live link never opened on the receiver",
                          [a, b], r"content row|envelope|unopened|not opened")
            raise MeshError("baseline message never arrived")
        base.append(round(got[text] - t0, 1))
    ctx.step("link_flap:baseline", proves="with the link up a message opens on the other node", secs=base)

    worst = 0.0
    lost: List[str] = []
    for r, hold in enumerate(holds, 1):
        cut = px.drop(hold=hold)
        t_cut = time.monotonic()
        sent_a: List[str] = []
        sent_b: List[str] = []
        refused: List[Any] = []
        reads: Dict[str, float] = {a.name: 0.0, b.name: 0.0}
        sends: Dict[str, float] = {a.name: 0.0, b.name: 0.0}
        while time.monotonic() < t_cut + hold:
            # What a client's 5 s poll costs on each node while the link is
            # down: a local read must not wait on the network.
            for n in (a, b):
                t1 = time.monotonic()
                n.messages(room)
                reads[n.name] = max(reads[n.name], round(time.monotonic() - t1, 2))
            text = f"flap {r} a{len(sent_a)} {os.urandom(3).hex()}"
            t1 = time.monotonic()
            st, body = a.say(room, text)
            sends[a.name] = max(sends[a.name], round(time.monotonic() - t1, 2))
            (sent_a if st < 300 else refused).append(text if st < 300 else (a.name, st, str(body)[:120]))
            if not sent_b and time.monotonic() > t_cut + hold / 2:
                text = f"flap {r} b0 {os.urandom(3).hex()}"
                t1 = time.monotonic()
                st, body = b.say(room, text)
                sends[b.name] = max(sends[b.name], round(time.monotonic() - t1, 2))
                (sent_b if st < 300 else refused).append(text if st < 300 else (b.name, st, str(body)[:120]))
            time.sleep(5)
        t_back = t_cut + hold
        try:
            wait_for(f"{b.name}'s link to come back", lambda: px.live() > 0 or None, 120, every=0.5)
            relinked = round(time.monotonic() - t_back, 1)
        except MeshError:
            ctx.step.fail(f"link_flap:{r}:relink_NOT", "the node did not redial its mesh address within 120 s of "
                          "the network's return", [b], r"connection lost|reconnect|connect to|dial")
            raise
        deadline = time.monotonic() + ctx.args.arrive_wait
        on_b = _opens_at(b, room, sent_a, deadline)
        on_a = _opens_at(a, room, sent_b, deadline)
        late = [round(on_b[t] - t_back, 1) for t in sent_a if t in on_b] + \
               [round(on_a[t] - t_back, 1) for t in sent_b if t in on_a]
        missing = [t for t in sent_a if t not in on_b] + [t for t in sent_b if t not in on_a]
        lost += missing
        worst = max([worst] + late)
        slow = {k: v for k, v in {**{f"read:{k}": v for k, v in reads.items()},
                                  **{f"send:{k}": v for k, v in sends.items()}}.items() if v > READ_BOUND_S}
        if slow:
            ctx.step.fail(f"link_flap:{r}:local_NOT", f"a read or a send on a node took more than {READ_BOUND_S:.0f} s "
                          "while the link was down: the client polls one request at a time, so a slow answer "
                          "stalls its screen", [a, b], r"mail|pass|lock|deadline|abandon", slowest=slow)
        else:
            ctx.step(f"link_flap:{r}:local", proves="reads and sends answer promptly on both nodes while the link "
                     "is down", slowest_read_secs=reads, slowest_send_secs=sends)
        ok = not missing and not refused and all(x <= bound for x in late)
        if ok:
            ctx.step(f"link_flap:{r}", proves=f"every message sent during a {hold:.0f} s cut opens on the other "
                     f"node within {bound:.0f} s of the link's return", cut_links=cut, relinked_after=relinked,
                     sent=len(sent_a) + len(sent_b), opened_after_return_secs=late)
        else:
            ctx.step.fail(f"link_flap:{r}_NOT", f"a message sent during a {hold:.0f} s cut was refused, lost, or "
                          f"opened more than {bound:.0f} s after the link's return", [a, b],
                          r"content row|envelope|unopened|not opened|connection lost|reconnect|withheld|reask",
                          cut_links=cut, relinked_after=relinked, opened_after_return_secs=late,
                          never_opened=missing, refused=refused)
    ctx.step("link_flap:summary", proves="the worst delay after a link's return, over every cut",
             worst_secs=worst, lost=len(lost), cuts=len(holds), baseline_secs=base)


def stage_codes_room3(ctx: Ctx) -> None:
    """A room of THREE, the nodes linked by codes alone: A founds it and
    invites B and C; each accepts; a member's voice concludes the second
    admission; every member's message opens on the other two."""
    a, b, c = _people(ctx, 3)
    wait = ctx.args.arrive_wait
    st, made = a.api("POST", "/v1/communities", {"name": "three by code", "private": True})
    room = (made or {}).get("community_id") if isinstance(made, dict) else None
    ctx.step("room3:found", proves="A founds a private room", status=st, room=room)
    if st not in (200, 201) or not room:
        ctx.step.fail("room3:found_NOT", "the room was not founded", [a], r"communit|room|found", seen=str(made)[:300])
        raise MeshError(f"no room: {made}")
    ctx.values["room3"] = room
    seated = [a]
    for inv in (b, c):
        st, body = a.api("POST", f"/v1/communities/{room}/members", {"key_id": inv.person})
        ctx.step(f"room3:invite:{inv.name}", proves="the invitation leaves with no introduction", status=st,
                 body=str(body)[:200])
        if st not in (200, 201, 202):
            ctx.step.fail(f"room3:invite_NOT:{inv.name}", "the invitation did not leave", [a, inv],
                          r"invit|binding|fetch|route|dial")
            raise MeshError(f"invite {inv.name} {st}: {body}")
        wait_for(f"{inv.name} to hold the invitation", lambda inv=inv: _invited(inv, room), wait)
        st, body = inv.api("POST", f"/v1/self/invites/{room}/accept", {})
        ctx.step(f"room3:accept:{inv.name}", status=st, body=str(body)[:160])
        if st not in (200, 201, 202):
            raise MeshError(f"accept {inv.name} {st}: {body}")
        # Past the founder alone, an admission waits on the seated members' voices.
        deadline = time.monotonic() + wait
        while time.monotonic() < deadline:
            for m in seated:
                m.api("GET", "/v1/self/invites")
                st, pend = m.api("GET", f"/v1/chat/{room}/pending")
                for p in (pend or {}).get("pending", []) if isinstance(pend, dict) else []:
                    pid = p.get("attestation_id") or p.get("row") or p.get("id")
                    if pid and p.get("may_voice"):
                        vs, vb = m.api("POST", f"/v1/chat/{room}/pending/{pid}/voice", {})
                        ctx.step(f"room3:voice:{m.name}:{inv.name}", status=vs, body=str(vb)[:120])
            st, row = a.api("GET", f"/v1/communities/{room}")
            row = row if isinstance(row, dict) and row.get("community_id") else (row or {}).get("data", {})
            if row.get("member_count") == len(seated) + 1:
                break
            time.sleep(2)
        seated.append(inv)
        _seated(ctx, f"room3:{inv.name}", room, seated, wait)
    for src in (a, b, c):
        text = f"{src.name} to the room {os.urandom(3).hex()}"
        for dst in (a, b, c):
            if dst is not src:
                deliver(ctx, src, dst, room, text, wait, label=":room3")
                text = f"{src.name} to the room {os.urandom(3).hex()}"


def stage_traces(ctx: Ctx) -> None:
    """The owner's trace read route (FSD/SERVER_0_6_TRACES_LOCAL.md §6)."""
    for n in ctx.mesh.people:
        if not n.token:
            continue
        st0, b0 = n.api("GET", "/v1/traces", token=None)
        st1, b1 = n.api("GET", "/v1/traces", token="not-a-session")
        st2, b2 = n.api("GET", "/v1/traces")
        st3, _ = n.api("GET", "/v1/traces/no-such-trace")
        refused = lambda st, b: st == 403 and "traces.owner_session_required" in json.dumps(b)  # noqa: E731
        ok = refused(st0, b0) and refused(st1, b1) and st2 == 200 and st3 == 404
        ctx.step(f"traces:{n.name}", proves="the trace routes serve only the owner's session: 403 without, "
                 "the list with, 404 for an unknown trace", no_bearer=st0, bad_bearer=st1, owner=st2,
                 listed=len(b2) if isinstance(b2, list) else (b2 or {}).get("traces"), unknown=st3)
        if not ok:
            ctx.step.fail(f"traces_NOT:{n.name}", "the trace routes' owner gate or list answered otherwise",
                          [n], r"trace")


def stage_claim_portable(ctx: Ctx) -> None:
    """THE OWNER'S KEY STAYS ON ITS MEDIUM: an unclaimed node is claimed with
    a portable keyset (`<alias>.ed25519.seed` + `<alias>.mldsa65.seed`) read in
    place by `ciris-server claim --owner-key-dir`, at federation scope. The
    folder is left exactly as it was, and no owner home is made."""
    import hashlib, os, subprocess
    new = next(n for n in ctx.mesh.nodes.values() if not n.token)
    keys = ctx.mesh.work / "portable-owner"
    keys.mkdir(mode=0o700, exist_ok=True)
    alias = "harness-portable-owner"
    for half in ("ed25519", "mldsa65"):
        f = keys / f"{alias}.{half}.seed"
        f.write_bytes(os.urandom(32))
        f.chmod(0o600)
    (keys / f"{alias}.backend").write_text("software")

    def listing() -> Dict[str, str]:
        return {f.name: hashlib.sha256(f.read_bytes()).hexdigest()[:12] for f in sorted(keys.iterdir())}

    before = listing()
    code = new.node_code()["code"]
    pin_file = wait_for(f"{new.name} claim_pin_file", lambda: new.setup_status().get("claim_pin_file"), 90)
    out = subprocess.run([str(new.binary), "claim", "--owner-key-dir", str(keys), "--node-code", code,
                          "--claim-pin-file", pin_file, "--cohort-scope", "federation", "--target-url", new.url],
                         capture_output=True, text=True, timeout=180)
    blob = out.stdout[out.stdout.find("{"):] if "{" in out.stdout else ""
    try:
        got = json.loads(blob)
    except Exception:  # noqa: BLE001
        got = {}
    token = got.get("access_token") or ""
    ctx.step("claim_portable:claimed", proves="the claim is taken with the key read from its folder",
             exit=out.returncode, has_token=bool(token), owner=str(got.get("identity_key_id"))[:60],
             binding=bool(got.get("owner_binding_attestation_id")))
    if out.returncode != 0 or not token:
        ctx.step.fail("claim_portable:claimed_NOT", "the claim with a portable keyset was refused", [new], r"claim|owner",
                      seen=(out.stderr or out.stdout)[-600:])
        raise MeshError("portable claim failed")
    after = listing()
    ctx.step("claim_portable:folder_untouched", proves="nothing was written beside the seeds, and they are unchanged",
             same=before == after, files=sorted(after))
    if before != after:
        ctx.step.fail("claim_portable:folder_CHANGED", "the claim wrote to the key folder", [new], r"claim", before=before, after=after)
    new.token = token
    status = new.setup_status()
    st, again = new.api("POST", "/v1/setup/root", {"node_code": code, "claim_pin": "AAAA-AAAA", "cohort_scope": "self"},
                        token=None)
    ctx.step("claim_portable:closed", proves="first run is over, no PIN file is named, and a second claim is refused",
             is_first_run=status.get("is_first_run"), pin_file=status.get("claim_pin_file"), second_claim=st)
    if status.get("is_first_run") is not False or status.get("claim_pin_file") or st not in (401, 409):
        ctx.step.fail("claim_portable:closed_NOT", "the node still takes a first-run claim", [new], r"claim|setup",
                      seen=str(again)[:300])
    st, owned = new.api("GET", "/v1/setup/owned-nodes", token=None)
    st2, health = new.api("GET", "/health", token=None)
    ctx.step("claim_portable:scope", proves="the binding was born at federation scope: the node reads as announced",
             owned_status=st, owned=str(owned)[:400], canonical_announce=((health or {}).get("node") or {}).get("canonical_announce")
             if isinstance(health, dict) else None)
    announced = any(n.get("is_self") and n.get("announced") for n in (owned or {}).get("nodes", [])) \
        if isinstance(owned, dict) else False
    if not announced:
        ctx.step.fail("claim_portable:scope_NOT", "a federation-scope claim left the node unannounced", [new],
                      r"owner|announce", seen=str(owned)[:300])
    import urllib.parse
    owner_id = str(got.get("identity_key_id"))
    st3, listed = new.api("GET", "/v1/federation/people/" + urllib.parse.quote(owner_id, safe="") + "/nodes", token=None)
    in_list = isinstance(listed, dict) and new.node_code().get("key_id") in (listed.get("nodes") or [])
    ctx.step("claim_portable:listed", proves="the person's announced nodes (the read a seat's boot check uses) name this node",
             status=st3, listed=str(listed)[:300], names_this_node=in_list)
    if not in_list:
        ctx.step.fail("claim_portable:listed_NOT", "the announced-nodes read does not see a federation-scope claim",
                      [new], r"announce|owner", seen=str(listed)[:300])
    new.stop()
    new.start(health_timeout=ctx.args.ready_wait)
    st4, listed2 = new.api("GET", "/v1/federation/people/" + urllib.parse.quote(owner_id, safe="") + "/nodes", token=None)
    ctx.step("claim_portable:listed_after_restart", proves="and still does after a restart", status=st4,
             listed=str(listed2)[:300])
    if not (isinstance(listed2, dict) and new.node_code().get("key_id") in (listed2.get("nodes") or [])):
        ctx.step.fail("claim_portable:listed_after_restart_NOT", "after a restart the node is not among the owner's "
                      "announced nodes", [new], r"announce|owner|SEATED", seen=str(listed2)[:300])
    me = new.whoami()
    ctx.step("claim_portable:owner", proves="/v1/auth/me names the portable key's person as the owner", person=me[:70],
             matches=bool(me) and me == str(got.get("identity_key_id")))


def stage_fed_claim_link(ctx: Ctx) -> None:
    """A NODE CLAIMED AT FEDERATION SCOPE IS HELD BY THE NODE IT DIALS: alice
    announces; phone (dialling alice, unclaimed until now) is claimed at
    federation with a portable key; then alice must come to list phone's node
    among its owner's announced nodes, which only rows crossing a completed
    link can do (CI 12-06: the canonical refused every agent 3.0 node,
    `mesh_peer_no_route_after_hello`, because their route still said `self`)."""
    import os, subprocess, urllib.parse
    alice = ctx.mesh.nodes["alice"]
    phone = ctx.mesh.nodes["phone"]
    st, body = alice.api("POST", "/v1/federation/announce", {})
    ctx.step("fed_link:alice_announced", proves="the dialled node is announced (a seat)", status=st)
    keys = ctx.mesh.work / "fed-owner"
    keys.mkdir(mode=0o700, exist_ok=True)
    alias = "harness-fed-owner"
    for half in ("ed25519", "mldsa65"):
        f = keys / f"{alias}.{half}.seed"
        f.write_bytes(os.urandom(32))
        f.chmod(0o600)
    code = phone.node_code()["code"]
    pin_file = wait_for("phone claim_pin_file", lambda: phone.setup_status().get("claim_pin_file"), 90)
    out = subprocess.run([str(phone.binary), "claim", "--owner-key-dir", str(keys), "--node-code", code,
                          "--claim-pin-file", pin_file, "--cohort-scope", "federation", "--target-url", phone.url],
                         capture_output=True, text=True, timeout=180)
    blob = out.stdout[out.stdout.find("{"):] if "{" in out.stdout else ""
    got = json.loads(blob) if blob else {}
    owner = str(got.get("identity_key_id") or "")
    ctx.step("fed_link:claimed", proves="phone is claimed at federation from first run", exit=out.returncode,
             owner=owner[:60])
    if not owner:
        ctx.step.fail("fed_link:claimed_NOT", "the claim failed", [phone], r"claim", seen=(out.stderr or out.stdout)[-400:])
        raise MeshError("claim failed")
    phone_node = phone.node_code().get("key_id")
    t0 = time.monotonic()

    def held() -> Optional[bool]:
        st, l = alice.api("GET", "/v1/federation/people/" + urllib.parse.quote(owner, safe="") + "/nodes", token=None)
        return True if st == 200 and phone_node in ((l or {}).get("nodes") or []) else None
    try:
        wait_for("alice to hold phone's announced node", held, min(ctx.args.arrive_wait, 90), every=2)
        ctx.step("fed_link:held", proves="alice holds phone's federation rows: the link completed and rows crossed",
                 secs=round(time.monotonic() - t0, 1))
    except MeshError:
        ctx.step.fail("fed_link:held_NOT", "alice never held phone's rows: the link to it did not complete",
                      [alice, phone], r"no_route_after_hello|promotion_timeout|handshake|own route")
    # ...and across a restart of phone (the route kept must still say federation).
    phone.stop()
    phone.start(health_timeout=ctx.args.ready_wait)
    lines = [l for l in phone.grep(r"own route") if "federation" in l or "kept" in l or "published" in l]
    ctx.step("fed_link:restart", proves="after a restart phone's route in force states federation",
             own_route=[l[-160:] for l in lines[-3:]])


# ── the seat's shape ─────────────────────────────────────────────────────────
#
# A seat's cost is set by what it HOLDS and by who ARRIVES, and a three-node
# mesh with fifty rows shows neither. `churn` loads the canonical the way one
# day of CI did (2026-12-08: about 1,250 claimed, announced nodes that then
# vanished, each leaving key records and occurrence rows); `arrive` starts the
# two people against that seat; `seat_cost` reads what serving them cost.

SEAT_TOKENS = ("mesh_advertise_ids_first_sync", "mesh_advertise_ids_class0", "mesh_advertise_withheld",
               "mesh_advertise_withheld_dropped", "mesh_advertise_rewind", "mesh_advertise_reask_rewalk",
               "mesh_readvertise_pass", "mesh_row_served", "mesh_row_served_bytes", "mesh_load_page_lowered",
               "mesh_repl_started", "mesh_link_closed_peer")


def _cpu_ticks(pid: int) -> int:
    with open(f"/proc/{pid}/stat", encoding="ascii", errors="replace") as f:
        rest = f.read().rsplit(")", 1)[1].split()
    return int(rest[11]) + int(rest[12])


def _seat_sample(n: Node) -> Record:
    """The seat's CPU so far (seconds) and its mesh counters."""
    st, body = n.api("GET", "/v1/federation/metrics", token=None, timeout=20)
    data = (body or {}).get("data") or {} if st == 200 else {}
    totals = data.get("metrics_totals") or {}
    pid = n.proc.pid if n.proc else 0
    # The Reticulum layer's own counters (vanished, idle_reaped, stalled, …)
    # are on the operator's OTLP export only.
    layer: Dict[str, int] = {}
    st2, otlp = n.api("GET", "/v1/node/telemetry/otlp/metrics", timeout=20)
    if st2 == 200:
        try:
            for m in otlp["resourceMetrics"][0]["scopeMetrics"][0]["metrics"]:
                if m.get("name") == "ciris.edge.layer":
                    for dp in m["sum"]["dataPoints"]:
                        tok = next((a["value"].get("stringValue") for a in dp.get("attributes", [])
                                    if a.get("key") == "ciris.edge.token"), None)
                        if tok:
                            layer[f"layer_{tok}"] = int(dp.get("asInt", 0))
        except (KeyError, IndexError, TypeError, ValueError):
            pass
    # The allocator's own count of bytes in use (CIRISEdge#1117): what the
    # process holds, as opposed to what the allocator has not given back.
    heap: Dict[str, int] = {}
    st3, mem = n.api("GET", "/v1/node/diagnostics/memory", timeout=20)
    if st3 == 200 and isinstance(mem, dict):
        mem = mem.get("data") or mem
        try:
            heap["heap_in_use"] = int((mem.get("mallinfo2") or {}).get("uordblks") or 0)
            # What the allocator holds from the system (arena + mmapped) and
            # how much of that is free inside it: memory the node has let go
            # of but the kernel has not necessarily got back.
            mi = mem.get("mallinfo2") or {}
            heap["heap_arena"] = int(mi.get("arena") or 0)
            heap["heap_free"] = int(mi.get("fordblks") or 0)
            heap["heap_mmapped"] = int(mi.get("hblkhd") or 0)
            heap["rss_anon_kb"] = int(str((mem.get("proc") or {}).get("RssAnon") or "0").split()[0])
        except (TypeError, ValueError):
            pass
    return {"cpu_s": round(_cpu_ticks(pid) / os.sysconf("SC_CLK_TCK"), 2) if pid else None,
            "at": time.monotonic(), "host": data.get("host"), **heap,
            # every mesh counter, so a window's deltas can be read in full
            **{k.replace("mesh_", "", 1): int(v) for k, v in totals.items() if isinstance(v, int)},
            **layer,
            **{t.replace("mesh_", ""): int(totals.get(t, 0)) for t in SEAT_TOKENS},
            # persist 62.5.0's read-side work; absent on an older pin.
            **{f"persist_{k}": int(v) for k, v in (data.get("persist_ask") or {}).items()},
            # edge's kept-session gauges (CIRISEdge#1117); absent before its fix.
            **{f"sessions_{k}": int(v) for k, v in (data.get("replication_sessions") or {}).items()}}


def _seat_store(n: Node) -> Record:
    """What the seat's store holds, read from its file (counts only)."""
    import sqlite3
    db = n.home / "data" / "ciris_engine.db"
    try:
        con = sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=10)
        try:
            rows, size = con.execute("select count(*), coalesce(sum(length(bytes)),0) from ceg_statements").fetchone()
            keys = con.execute("select count(*) from federation_keys").fetchone()[0]
        finally:
            con.close()
        return {"statements": rows, "statement_bytes": size, "keys": keys}
    except Exception as e:  # noqa: BLE001
        return {"unread": str(e)[:200]}


def _delta(a: Record, b: Record) -> Record:
    return {k: round(b[k] - a[k], 2) for k in b if isinstance(b.get(k), (int, float)) and isinstance(a.get(k), (int, float))}


def _churn_holdings(n: Node, out_dir: str) -> None:
    """Wait until `n`'s store stops growing, then write its statements by
    family (a read-only copy of the database; the node keeps running)."""
    import sqlite3  # noqa: PLC0415
    db = n.home / "data" / "ciris_engine.db"

    def read() -> Dict[str, List[str]]:
        try:
            c = sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=5)
            try:
                rows = c.execute("SELECT hex(statement_id), COALESCE(family, typ) FROM ceg_statements").fetchall()
            finally:
                c.close()
        except sqlite3.Error:
            return {}
        out: Dict[str, List[str]] = {}
        for sid, fam in rows:
            out.setdefault(str(fam), []).append(sid)
        return out
    last, quiet_since, t0 = -1, time.monotonic(), time.monotonic()
    held: Dict[str, List[str]] = {}
    while time.monotonic() - t0 < 180:
        held = read()
        count = sum(len(v) for v in held.values())
        if count != last:
            last, quiet_since = count, time.monotonic()
        elif time.monotonic() - quiet_since >= 10:
            break
        time.sleep(2)
    with open(os.path.join(out_dir, f"{n.name}.json"), "w") as fh:
        json.dump({"waited_s": round(time.monotonic() - t0, 1), "count": last,
                   "families": {k: sorted(v) for k, v in held.items()}}, fh)


def stage_churn(ctx: Ctx) -> None:
    """Throwaway nodes, `--churn-wave` at a time: each boots against the
    canonical, is claimed by a fresh person, announces, and is then KILLED
    (no clean stop, as a CI runner ends). Their rows stay on the seat."""
    import shutil
    from concurrent.futures import ThreadPoolExecutor
    seat = ctx.mesh.canonicals[0]
    total, wave = int(ctx.args.churn), max(1, int(ctx.args.churn_wave))
    keys = [c.node_code().get("key_id") for c in ctx.mesh.canonicals]
    before, store0 = _seat_sample(seat), _seat_store(seat)
    ctx.values["seat_before_churn"] = before
    ctx.step("churn:start", proves="the seat before any throwaway node", nodes=total, wave=wave, store=store0,
             heap_mb=_mb(before.get("heap_in_use")))
    done = failed = 0
    errors: List[str] = []

    # CIRIS_HARNESS_CHURN_HOLDINGS=<dir>: before a peer is killed, wait until
    # its store stops growing (10 s quiet, 180 s cap) and write what it holds
    # (statement ids by family) to <dir>/<peer>.json, so two builds' serving
    # can be compared row by row (persist 62.7.0 parity, 12-11).
    holdings_dir = os.environ.get("CIRIS_HARNESS_CHURN_HOLDINGS", "").strip()
    if holdings_dir:
        os.makedirs(holdings_dir, exist_ok=True)

    def one(n: Node) -> Optional[str]:
        name = n.name
        try:
            n.start(health_timeout=ctx.args.ready_wait)
            n.claim()
            st, _ = n.api("POST", "/v1/federation/announce", {})
            if st not in (200, 201):
                return f"{name}: announce {st}"
            # Its announce package must reach the seat before it vanishes.
            who = n.node_code().get("key_id") or ""
            wait_for(f"{name} known to the seat", lambda: seat.api(
                "GET", f"/v1/federation/peers/{who}", timeout=10)[0] == 200, 60, every=2.0)
            if holdings_dir:
                _churn_holdings(n, holdings_dir)
            return None
        except MeshError as e:
            return f"{name}: {str(e)[:160]}"
        finally:
            if n.proc and n.proc.poll() is None:
                try:
                    os.killpg(n.proc.pid, signal.SIGKILL)
                    n.proc.wait(timeout=10)
                except (ProcessLookupError, subprocess.TimeoutExpired):
                    pass
            n.proc = None

    t0 = time.monotonic()
    port_base = ctx.mesh._next_port  # noqa: SLF001
    for start in range(0, total, wave):
        # Ports are handed out here, one thread, before the wave starts; a
        # wave reuses the pairs the killed wave before it gave back.
        ctx.mesh._next_port = port_base  # noqa: SLF001
        batch = []
        for i in range(start, min(total, start + wave)):
            n = ctx.mesh.add(f"churn{i:04d}", start=False)
            n.env["CIRIS_MAIL_FORWARDERS"] = ",".join(k for k in keys if k)
            batch.append(n)
        with ThreadPoolExecutor(max_workers=wave) as pool:
            for err in pool.map(one, batch):
                if err:
                    failed += 1
                    errors.append(err)
                else:
                    done += 1
        for n in batch:
            ctx.mesh.nodes.pop(n.name, None)
            shutil.rmtree(n.home.parent, ignore_errors=True)
        # A killed node's ports come back before the next wave takes them.
        time.sleep(1)
        if (start // wave) % 10 == 9 or start + wave >= total:
            s = _seat_sample(seat)
            ctx.step("churn:progress", done=done, failed=failed, secs=round(time.monotonic() - t0),
                     seat_cpu_s=s["cpu_s"], first_sync=s["advertise_ids_first_sync"], store=_seat_store(seat),
                     heap_mb=_mb(s.get("heap_in_use")), sessions_started=s.get("node_repl_started"))
    after = _seat_sample(seat)
    ctx.values["seat_after_churn"] = after
    ctx.values["churn_done"] = done
    ctx.values["last_kill_at"] = time.monotonic()
    brief = ("cpu_s", "advertise_ids_first_sync", "advertise_ids_live", "advertise_ids_class0", "advertise_withheld",
             "advertise_rewind", "advertise_reask_pass", "advertise_reask_asked", "advertise_reask_rewalk",
             "readvertise_pass", "row_served", "row_served_bytes", "node_repl_started", "node_repl_ended",
             "node_links_dropped", "load_page_lowered", "load_page_paused", "layer_vanished", "layer_idle_reaped",
             "layer_stalled")
    d = _delta(before, after)
    ctx.step("churn:done", proves="the seat holds the rows of nodes that are gone", done=done, failed=failed,
             errors=errors[:5], seat={k: d.get(k) for k in brief if k in d},
             persist={k[8:]: v for k, v in d.items() if k.startswith("persist_")}, store=_seat_store(seat))
    if done < total * 0.9:
        ctx.step.fail("churn_NOT", "fewer than nine in ten throwaway nodes reached the seat: the seat is not "
                      "loaded as intended, so its cost below is not the cost asked about", [seat], r"claim|announce|WARN")


def _mb(v: Any) -> Optional[float]:
    return round(int(v) / 2**20, 1) if v else None


def _seat_tools(ctx: Ctx, seat: Node) -> None:
    """Run read-only diagnostic scripts against the settled seat, IN THIS
    PROCESS. `CIRIS_HARNESS_SEAT_TOOLS` is `;`-separated `path [args…]`; each
    script runs with `sys.argv = [path, <seat pid>, args…]` and its output
    goes to `<work>/seat-tool-<n>-<name>.txt`.

    In this process because of who may read `/proc/<pid>/mem`: under the
    usual ptrace scope only an ancestor of the seat, which the harness is and
    a separate command is not. Meant for the heap walkers that told what a
    seat's memory was made of (CIRISEdge#1117, CIRISPersist#1330)."""
    spec = os.environ.get("CIRIS_HARNESS_SEAT_TOOLS", "").strip()
    if not spec or not seat.proc:
        return
    import contextlib
    import runpy
    for i, one in enumerate(x.strip() for x in spec.split(";") if x.strip()):
        path, *args = one.split()
        out = ctx.mesh.work / f"seat-tool-{i}-{Path(path).stem}.txt"
        argv, t0, err = sys.argv, time.monotonic(), None
        try:
            sys.argv = [path, str(seat.proc.pid), *args]
            with open(out, "w", encoding="utf-8") as fh, contextlib.redirect_stdout(fh):
                runpy.run_path(path, run_name="__main__")
        except SystemExit:
            pass
        except Exception as e:  # noqa: BLE001
            err = f"{type(e).__name__}: {e}"[:300]
        finally:
            sys.argv = argv
        ctx.step(f"seat_tool:{Path(path).stem}", ok=err is None, output=str(out), error=err,
                 secs=round(time.monotonic() - t0, 1), proves="a diagnostic read of the settled seat")


def stage_seat_memory(ctx: Ctx) -> None:
    """CIRISEdge#1117: what the seat still holds in memory for peers that are
    gone. Every throwaway node was killed; after `--settle` seconds the seat's
    heap in use is read again. Kept per peer ever seen = (settled - before) /
    peers. The budget is `--peer-heap-kb`."""
    seat = ctx.mesh.canonicals[0]
    before, after = ctx.values["seat_before_churn"], ctx.values["seat_after_churn"]
    done = max(1, int(ctx.values.get("churn_done") or 0))
    if not before.get("heap_in_use"):
        ctx.step.fail("seat_memory_NOT", "the seat's memory report did not answer, so nothing was measured", [seat], r"diagnostics")
        return
    settle = max(0, int(ctx.args.settle))
    waited = time.monotonic() - ctx.values.get("last_kill_at", time.monotonic())
    if waited < settle:
        time.sleep(settle - waited)
    s = _seat_sample(seat)
    kept = int(s.get("heap_in_use", 0)) - int(before["heap_in_use"])
    per_peer_kb = round(kept / done / 1024, 1)
    _seat_tools(ctx, seat)
    budget = float(ctx.args.peer_heap_kb)
    ctx.step("seat_memory:per_peer",
             ok=per_peer_kb <= budget,
             proves="the seat's memory does not grow with the number of peers that have ever connected",
             peers=done, settle_s=settle, budget_kb_per_peer=budget, kept_kb_per_peer=per_peer_kb,
             heap_mb={"before": _mb(before.get("heap_in_use")), "after_churn": _mb(after.get("heap_in_use")),
                      "settled": _mb(s.get("heap_in_use"))},
             rss_anon_mb={"before": round(before.get("rss_anon_kb", 0) / 1024),
                          "after_churn": round(after.get("rss_anon_kb", 0) / 1024),
                          "settled": round(s.get("rss_anon_kb", 0) / 1024)},
             # Given back: resident memory should follow the heap down once
             # the peers are gone. `allocator_mb` is what malloc holds from
             # the system and how much of it is free inside the arenas.
             allocator_mb={"arena": _mb(s.get("heap_arena")), "free_inside": _mb(s.get("heap_free")),
                           "mmapped": _mb(s.get("heap_mmapped"))},
             resident_growth_over_heap_growth=round(
                 (s.get("rss_anon_kb", 0) - before.get("rss_anon_kb", 0)) * 1024 / max(1, kept), 2) if kept > 0 else None,
             sessions_started=s.get("node_repl_started"), sessions_ended=s.get("node_repl_ended"),
             sessions_live=s.get("node_repl_started", 0) - s.get("node_repl_ended", 0), store=_seat_store(seat),
             # What each layer says it holds, where its pin reports it:
             # persist 62.6.1's kept-state gauges (CIRISPersist#1330) and
             # edge's kept-session counters (CIRISEdge#1117).
             kept_state={k: s[k] for k in ("persist_scan_rows", "persist_scan_generations_kept",
                                           "persist_row_cache_bytes", "persist_row_cache_rows",
                                           "persist_row_cache_evicted", "persist_scans_built",
                                           "persist_scans_advanced", "persist_generations_seen",
                                           "persist_head_cache_bytes", "persist_head_cache_rows",
                                           "persist_head_cache_evicted", "persist_key_lane_unsettled",
                                           "node_repl_kept_evicted", "node_repl_kept_expired", "sessions_live",
                                           "sessions_kept", "sessions_kept_bulk", "sessions_kept_bytes",
                                           "sessions_evicted", "sessions_expired") if k in s})
    if per_peer_kb > budget:
        ctx.step.fail("seat_memory:per_peer_NOT", f"the seat still holds {per_peer_kb} KiB of heap per peer that has "
                      f"gone (budget {budget} KiB): its memory grows with every peer that ever connected "
                      "(CIRISEdge#1117: ended replication sessions are kept)", [seat], r"repl|session|memory")


def stage_arrive(ctx: Ctx) -> None:
    """The topology's `late` nodes start now: fresh nodes meeting a full seat."""
    seat = ctx.mesh.canonicals[0]
    # Let the churn's tail drain first, so what follows is the pair's cost.
    time.sleep(30)
    s = _seat_sample(seat)
    ctx.values["seat_at_arrive"] = s
    ctx.values["seat_store_at_arrive"] = _seat_store(seat)
    ctx.step("arrive:seat", proves="what the seat still carries for the nodes that are gone, as the pair arrives",
             secs_since_last_kill=round(time.monotonic() - ctx.values.get("last_kill_at", time.monotonic())),
             sessions_live=s.get("node_repl_started", 0) - s.get("node_repl_ended", 0),
             sessions_started=s.get("node_repl_started"), sessions_ended=s.get("node_repl_ended"),
             links=(s.get("host") or {}), layer_vanished=s.get("layer_vanished"), layer_idle_reaped=s.get("layer_idle_reaped"),
             store=ctx.values["seat_store_at_arrive"])
    ctx.values["arriving"] = True
    stage_boot(ctx)


def stage_seat_cost(ctx: Ctx) -> None:
    """What serving two fresh people cost the seat, and whether it goes quiet
    when they leave."""
    seat = ctx.mesh.canonicals[0]
    start, end = ctx.values["seat_at_arrive"], _seat_sample(seat)
    d = _delta(start, end)
    store0, store1 = ctx.values.get("seat_store_at_arrive") or {}, _seat_store(seat)
    wall = max(1.0, end["at"] - start["at"])
    served = max(1, int(d.get("row_served", 0)))
    # first_sync and live are disjoint; class0 overlaps both and is not added.
    advertised = int(d.get("advertise_ids_first_sync", 0)) + int(d.get("advertise_ids_live", 0))
    per_row = round(advertised / served, 1)
    ctx.step("seat_cost:pair_up", proves="the seat's cost while two fresh claimed nodes sync, add each other, "
             "chat and pass a file", wall_s=round(wall), cpu_s=d.get("cpu_s"), cores=round((d.get("cpu_s") or 0) / wall, 2),
             ids_advertised=advertised, rows_served=d.get("row_served"), ids_per_row_served=per_row,
             rewalks=d.get("advertise_reask_rewalk"), rewinds=d.get("advertise_rewind"),
             page_lowered=d.get("load_page_lowered"), page_paused=d.get("load_page_paused"),
             sessions=d.get("node_repl_started"), store=store1,
             persist={k[8:]: v for k, v in d.items() if k.startswith("persist_")})
    # Persist 62.5.0: one whole-store scan per store change, shared by every
    # reader. More than that is the seat's old cost (a scan per feed page).
    if "persist_scans_built" in d and "persist_generations_seen" in d:
        # Since boot, not since the pair arrived: a window can cut between a
        # generation being met and its scan being built.
        changes = int(end["persist_generations_seen"])
        scans = int(end["persist_scans_built"])
        ctx.step("seat_cost:scans", proves="the seat builds at most one whole-store scan per store change",
                 scans_built=scans, store_changes=changes, scans_shared=end.get("persist_scans_shared"),
                 while_pair_up={"scans_built": d["persist_scans_built"], "store_changes": d["persist_generations_seen"]})
        if scans > changes:
            ctx.step.fail("seat_cost:scans_NOT", f"{scans} whole-store scans for {changes} store changes: a reader "
                          "is rebuilding the scan instead of sharing it", [seat], r"CAPACITY|advertise")
    ctx.step("seat_cost:tokens", proves="every seat counter that moved while the pair was up",
             moved={k: v for k, v in sorted(d.items()) if v and k not in ("at", "cpu_s") and not k.startswith("persist_")},
             sessions_live_at_end=end.get("node_repl_started", 0) - end.get("node_repl_ended", 0))
    budget = float(getattr(ctx.args, "seat_ids_per_row", 0) or 0)
    if budget and per_row > budget:
        ctx.step.fail("seat_cost:ids_per_row_NOT", f"the seat advertised {per_row} ids for each row it served "
                      f"(budget {budget}): a fresh node is told about the whole feed to be given a few rows",
                      [seat], r"CAPACITY|advertise")
    if int(d.get("load_page_lowered", 0) or 0) > 0:
        ctx.step.fail("seat_cost:page_lowered_NOT", "edge lowered its replication page on the seat: the load "
                      "verdict is feeding the walk (each page pays a fixed cost)", [seat], r"CAPACITY|LOAD PRESSURE")
    # The pair leaves the way a CI runner does.
    for n in ctx.mesh.people:
        if n.proc and n.proc.poll() is None:
            os.killpg(n.proc.pid, signal.SIGKILL)
            n.proc.wait(timeout=10)
    time.sleep(60)
    a = _seat_sample(seat)
    time.sleep(30)
    b = _seat_sample(seat)
    idle = round((b["cpu_s"] - a["cpu_s"]) / max(1.0, b["at"] - a["at"]), 2)
    ctx.step("seat_cost:after", proves="a minute after the pair left, the seat is quiet", cores=idle,
             budget=ctx.args.seat_idle_cpu, first_sync_still_climbing=b["advertise_ids_first_sync"] - a["advertise_ids_first_sync"])
    if idle > float(ctx.args.seat_idle_cpu):
        ctx.step.fail("seat_cost:idle_NOT", f"the seat still uses {idle} cores with nobody linked: work for peers "
                      "that are gone", [seat], r"CAPACITY|advertise|stall")


def stage_direct_after_accept_unannounced(ctx: Ctx) -> None:
    """The hold for two people who have NOT announced (their nodes are in
    their codes): before acceptance neither store can say yes."""
    ctx.values["direct_announce"] = False
    stage_direct_after_accept(ctx)


def stage_direct_after_accept_by_id(ctx: Ctx) -> None:
    """The hold with the add made by the person's ID alone."""
    ctx.values["add_by"] = "id"
    stage_direct_after_accept(ctx)


def stage_codes_both_ways(ctx: Ctx) -> None:
    """Two people who have NOT announced hand each other their codes, and
    each adds the other (CC on CIRISPersist#1140: "that is how they
    connect"). With `hidden` nodes the only link crosses the canonical: the
    field's two phones behind NAT."""
    a, b = ctx.pair()
    for n in (a, b):
        n.node_code()
    codes = {}
    for n in (a, b):
        st, body = n.api("GET", "/v1/self/contact-code")
        codes[n.name] = (body or {}).get("code") if isinstance(body, dict) else None
    for n, other in ((a, b), (b, a)):
        st, added = n.api("POST", "/v1/contacts", {"key_id": codes[other.name]})
        if st in (200, 201):
            time.sleep(8)
            ctx.step(f"codes_both:owner_rows:{n.name}", proves="the code dial asked the other node for its owner rows "
                     "(CIRISEdge#1104)", mine=_direct(n), theirs=_direct(other))
        ctx.step(f"codes_both:add:{n.name}", proves=f"{n.name} adds {other.name} by {other.name}'s code", status=st)
        if st not in (200, 201):
            ctx.step.fail(f"codes_both:add_NOT:{n.name}", "the add by code was refused", [n], r"contact|code",
                          seen=str(added)[:300])
            raise MeshError("add refused")
        time.sleep(3)


def stage_contact_request_unannounced(ctx: Ctx) -> None:
    """Two people who have NOT announced: A adds B by B's node code, and B
    SEES the request with no add-back and no canonical in the way: the code
    carries B's transport hint (Eric 2026-12-08: "If you have a nodecode, and
    send an invite, the other person sees it, without the canonical")."""
    ctx.values["request_announce"] = False
    try:
        stage_contact_request(ctx)
    finally:
        a, b = ctx.pair()
        ctx.step("request:owner_rows", proves="the code dial's owner rows, both sides (CIRISEdge#1104)",
                 a=_direct(a), b=_direct(b))


def stage_contact_request_by_id(ctx: Ctx) -> None:
    """The contact request with the add made by the person's ID alone."""
    ctx.values["add_by"] = "id"
    stage_contact_request(ctx)



# ─── CIRISServer#992: the owner after a day (the field case) ────────────────
#
# Eric's desktop, 12-09..12-12: the app signed in with Google on the node
# BEFORE it had an owner, then joined the person by the add-device code; a
# day later the owner session had expired, and Google sign-in reached an
# Observer: every owner surface 403. The same happens to any owner session
# older than a day on a joined device, whatever the sign-in. Test-anchor
# knobs: CIRIS_TEST_NATIVE_SIGNIN=1 (an ID token `harness-google:<sub>` is
# that Google account) and CIRIS_TEST_SESSION_TTL_SECS (sessions live that
# long instead of a day).

OWNER_SUB_992 = "harness-owner-992"
SESSION_TTL_992 = int(os.environ.get("CIRIS_TEST_SESSION_TTL_SECS") or 150)


def _phone(ctx: Ctx) -> Node:
    """The device that joins (the topology's unclaimed node), before and after it has a token."""
    return ctx.values.get("device_new") or next(n for n in ctx.mesh.nodes.values() if not n.token)


def stage_short_sessions(ctx: Ctx) -> None:
    """The run's nodes carry the two test-anchor knobs (the harness sets them
    in its own environment, so every node starts with them; restarting one
    device just before its join was itself a variable)."""
    have = {k: os.environ.get(k) for k in ("CIRIS_TEST_NATIVE_SIGNIN", "CIRIS_TEST_SESSION_TTL_SECS")}
    ctx.step("owner992:short_sessions", proves="every node runs with short sessions and the harness sign-in", **have)
    if have["CIRIS_TEST_NATIVE_SIGNIN"] != "1" or not have["CIRIS_TEST_SESSION_TTL_SECS"]:
        raise MeshError("run owner_after_a_day with CIRIS_TEST_NATIVE_SIGNIN=1 CIRIS_TEST_SESSION_TTL_SECS=150")


def _google(n: Node) -> Tuple[int, Any]:
    return n.api("POST", "/v1/auth/native/google", {"id_token": f"harness-google:{OWNER_SUB_992}"}, token=None)


def stage_signin_before_owner(ctx: Ctx) -> None:
    """The person signs in with Google on the new device before it has an owner."""
    new = _phone(ctx)
    st, cfg = new.api("POST", "/v1/auth/oauth/providers", {"provider": "google", "client_id": "harness-cid"}, token=None)
    st2, got = _google(new)
    body = got if isinstance(got, dict) else {}
    ctx.values["owner992_first"] = body
    ctx.step("owner992:signin_before_owner", proves="a sign-in before the node has an owner (fixed: held, no account)",
             provider_cfg=st, status=st2, held=body.get("held"), role=body.get("role"), user_id=body.get("user_id"),
             reason_id=body.get("reason_id"))


def _contacts(n: Node, token: Optional[str]) -> Tuple[int, Any]:
    return n.api("GET", "/v1/contacts", token=token)


def stage_owner_after_a_day(ctx: Ctx) -> None:
    """After the join: keep the sign-in (remember, password), let the owner
    session expire, restart, then every way back to the owner."""
    new = _phone(ctx)
    join_token = new.token
    st, _ = _contacts(new, join_token)
    ctx.step("owner992:join_session", proves="the join's owner session reads contacts", status=st)
    st_r, rem = new.api("POST", "/v1/auth/remember", {}, token=join_token)
    remember = (rem or {}).get("remember_token") if isinstance(rem, dict) else None
    st_p, _ = new.api("POST", "/v1/auth/owner/password",
                      {"password": "harness-owner-password", "username": "harness-owner"}, token=join_token)
    ctx.step("owner992:keep", proves="the app asks to stay signed in and sets a local password (fixed only)",
             remember=st_r, password=st_p)
    time.sleep(SESSION_TTL_992 + 5)
    new.stop()
    new.start()
    st, _ = _contacts(new, join_token)
    ctx.step("owner992:expired", proves="the owner session ended (a day passed, here seconds) across a restart", status=st)
    ways: Dict[str, Any] = {}
    if remember:
        st, s = new.api("POST", "/v1/auth/remember/session", {"remember_token": remember}, token=None)
        tok = (s or {}).get("access_token") if isinstance(s, dict) else None
        ways["remember"] = (st, (s or {}).get("role") if isinstance(s, dict) else None, _contacts(new, tok)[0] if tok else None)
    st, s = _google(new)
    tok = (s or {}).get("access_token") if isinstance(s, dict) else None
    ways["google"] = (st, (s or {}).get("role") if isinstance(s, dict) else None, _contacts(new, tok)[0] if tok else None,
                      (s or {}).get("user_id") if isinstance(s, dict) else None)
    st, s = new.api("POST", "/v1/auth/login", {"username": "harness-owner", "password": "harness-owner-password"}, token=None)
    tok = (s or {}).get("access_token") if isinstance(s, dict) else None
    ways["password"] = (st, (s or {}).get("role") if isinstance(s, dict) else None, _contacts(new, tok)[0] if tok else None)
    ctx.step("owner992:ways_back", proves="each way back to the owner: (status, role, contacts status)", **{k: str(v) for k, v in ways.items()})
    back = {k for k, v in ways.items() if v[2] == 200}
    for k in ("google", "remember", "password"):
        if k not in back:
            ctx.step.fail(f"owner992:{k}_NOT", f"after the owner session ended, {k} did not lead back to the owner",
                          [new], r"oauth|owner|session|remember|login", way=str(ways.get(k)))


def _trust(n: Node) -> Tuple[int, Any]:
    return n.api("GET", "/v1/trust-root")


def _owner_accepts(n: Node) -> Optional[List[Any]]:
    """The roots in force, when the owner accepts every one of them."""
    st, body = _trust(n)
    roots = body.get("roots") if isinstance(body, dict) else None
    if st == 200 and roots and all(r.get("owner_accepts") is True for r in roots):
        return roots
    return None


def stage_owner_accepts_roots(ctx: Ctx) -> None:
    """The owner's acceptance of each root in force (persist 62
    `produce::accept_root`): written after the claim, kept and not written
    again across a restart, withdrawn by the un-trust, and not written back
    at the next boot."""
    a, _ = ctx.pair()
    st, body = _trust(a)
    ctx.step("root_accept:read", proves="GET /v1/trust-root lists each root in force and the owner's acceptance",
             status=st, owner=(body or {}).get("owner") if isinstance(body, dict) else None,
             roots=str((body or {}).get("roots") if isinstance(body, dict) else body)[:300])
    try:
        roots = wait_for(f"{a.name}: the owner accepts every root in force", lambda: _owner_accepts(a), 60)
    except MeshError as e:
        ctx.step.fail("root_accept:claim_NOT", "after the claim the owner must hold a live acceptance of every "
                      "root in force (mesh_genesis::accept_roots_as_owner_here)", [a],
                      r"owner root acceptance|trust root ACCEPTED|accept", why=str(e)[:300])
        return
    names = [r["root"] for r in roots]
    ctx.step("root_accept:claim", proves="the claim wrote the owner's acceptance of each root in force",
             roots=names, bundles=[r.get("bundle", "")[:16] for r in roots])
    wrote_before = len(a.grep(r"trust root ACCEPTED BY THE OWNER"))
    a.stop()
    a.start()
    kept = _owner_accepts(a)
    wrote_after = len(a.grep(r"trust root ACCEPTED BY THE OWNER", since_start=True))
    ctx.step("root_accept:restart", proves="a restart keeps the acceptance and writes no second one",
             kept=bool(kept), written_before=wrote_before, written_this_boot=wrote_after)
    if not kept or wrote_after != 0:
        ctx.step.fail("root_accept:restart_NOT", "the acceptance must be held after a restart and not written twice",
                      [a], r"owner root acceptance|trust root ACCEPTED")
        return
    gone: Dict[str, Any] = {}
    for root in names:
        st, body = a.api("DELETE", f"/v1/trust-root/{root}")
        gone[root] = (st, (body or {}).get("withdrawn") if isinstance(body, dict) else str(body)[:200])
    st, body = _trust(a)
    after = {r["root"]: r.get("owner_accepts") for r in (body.get("roots") or [])} if isinstance(body, dict) else {}
    ctx.step("root_accept:untrust", proves="the un-trust withdraws the owner's acceptance (produce::accept_root_withdraw)",
             answers=str(gone), owner_accepts_after=str(after))
    if any(v[0] != 200 or v[1] is not True for v in gone.values()) or any(v is not False for v in after.values()) or not after:
        ctx.step.fail("root_accept:untrust_NOT", "DELETE /v1/trust-root/{root} must withdraw the owner's live acceptance",
                      [a], r"UN-TRUSTED|withdraw|trust_root")
        return
    a.stop()
    a.start()
    st, body = _trust(a)
    again = {r["root"]: r.get("owner_accepts") for r in (body.get("roots") or [])} if isinstance(body, dict) else {}
    rewrote = len(a.grep(r"trust root ACCEPTED BY THE OWNER", since_start=True))
    ctx.step("root_accept:stays_untrusted", proves="a boot after the un-trust does not accept the root again",
             owner_accepts=str(again), written_this_boot=rewrote)
    if rewrote != 0 or any(v is not False for v in again.values()) or not again:
        ctx.step.fail("root_accept:stays_untrusted_NOT", "a root the owner withdrew must stay withdrawn across a boot",
                      [a], r"owner root acceptance|trust root ACCEPTED")


def stage_registry_refusals(ctx: Ctx) -> None:
    """The build registry's routes answer on a node that holds no pipeline
    grant: a draft for an ungranted pipeline is refused by name, a name read
    lists nothing, and malformed or misdirected requests are refused. (A
    registration that stands needs a granted pipeline; not this stage.)"""
    if os.environ.get("CIRIS_REGISTRY_BUILDS") != "1":
        raise MeshError("run registry_refusals with CIRIS_REGISTRY_BUILDS=1 (the registry's routes are mounted "
                        "only where the host turns them on)")
    a, _ = ctx.pair()
    pipeline = a.identity().get("node_key_id") or ""
    body = {"kind": "build_manifest", "project": "ciris-harness", "version": "0.0.1",
            "target": "x86_64-unknown-linux-gnu", "manifest_hash": "ab" * 32, "manifest_size": 64,
            "pipeline_key_id": pipeline, "cites": []}
    seen: Dict[str, Any] = {}
    # A node that holds nothing about the pipeline first tries a seat (202),
    # then refuses by name. This scenario's mesh is isolated (every node is
    # given an explicit --bootstrap), so no seat is dialled here; a node
    # started on the production mesh (`production_mesh`) does reach one.
    first = None
    for _ in range(30):
        st, got = a.api("POST", "/v1/builds/draft", body, token=None)
        first = first if first is not None else st
        if st != 202:
            break
        time.sleep(1)
    seen["draft_first_status"] = first
    seen["draft_ungranted"] = (st, (got or {}).get("refusal") if isinstance(got, dict) else str(got)[:120])
    st, got = a.api("POST", "/v1/builds/draft", dict(body, kind="wheel"), token=None)
    seen["draft_kind_unknown"] = (st, (got or {}).get("refusal") if isinstance(got, dict) else str(got)[:120])
    st, got = a.api("POST", "/v1/builds/draft", dict(body, manifest_hash="AB" * 32), token=None)
    seen["draft_bad_digest"] = (st, (got or {}).get("refusal") if isinstance(got, dict) else str(got)[:120])
    st, got = a.api("GET", "/v1/builds/ciris-harness/0.0.1?target=x86_64-unknown-linux-gnu", token=None)
    seen["read_back_empty"] = (st, (got or {}).get("rows") if isinstance(got, dict) else str(got)[:120])
    st, got = a.api("POST", "/v1/builds", {"statement": "00"}, token=None)
    seen["statement_not_cose"] = (st, (got or {}).get("refusal") if isinstance(got, dict) else str(got)[:120])
    ctx.step("registry:refusals", proves="the build registry routes are mounted and refuse by name on a node "
             "with no pipeline grant", **{k: str(v) for k, v in seen.items()})
    want = {
        "draft_ungranted": (403, "pipeline_not_granted"),
        "draft_kind_unknown": (400, "kind_unknown"),
        "draft_bad_digest": (400, "malformed_body"),
        "read_back_empty": (200, []),
        "statement_not_cose": (400, "not_a_statement"),
    }
    for k, v in want.items():
        if seen.get(k) != v:
            ctx.step.fail(f"registry:{k}_NOT", f"expected {v}", [a], r"builds|registry", got=str(seen.get(k)))
    if seen.get("draft_first_status") != 202:
        ctx.step.fail("registry:draft_first_NOT", "the first ask about an unheld pipeline answers 202 while a seat "
                      "is tried", [a], r"builds|registry", got=str(seen.get("draft_first_status")))

STAGES: Dict[str, Callable[[Ctx], None]] = {
    "contact_request_by_id": stage_contact_request_by_id,
    "churn": stage_churn, "arrive": stage_arrive, "seat_cost": stage_seat_cost,
    "boot": stage_boot, "claim": stage_claim, "contact": stage_contact, "chat": stage_chat,
    "names": stage_names,
    "contact_request": stage_contact_request,
    "contact_request_away": stage_contact_request_away,
    "room_file": stage_room_file, "call": stage_call, "traces": stage_traces,
    "codes": stage_codes, "codes_chat": stage_codes_chat, "codes_room3": stage_codes_room3, "link_flap": stage_link_flap, "seat_memory": stage_seat_memory, "invite_restart": stage_invite_restart,
    "seat_gap": stage_seat_gap,
    "codes_restart": stage_codes_restart, "share": stage_share, "call_open_join": stage_call_open_join,
    "call_both": stage_call_both, "call_after_both": stage_call_after_both,
    "direct_after_accept": stage_direct_after_accept,
    "direct_after_accept_unannounced": stage_direct_after_accept_unannounced,
    "codes_both_ways": stage_codes_both_ways,
    "contact_request_unannounced": stage_contact_request_unannounced,
    "relay_cost": stage_relay_cost,
    "direct_after_accept_by_id": stage_direct_after_accept_by_id,
    "call3": stage_call3, "call_pair": stage_call_pair, "add_device": stage_add_device,
    "short_sessions": stage_short_sessions, "signin_before_owner": stage_signin_before_owner,
    "owner_after_a_day": stage_owner_after_a_day,
    "owner_accepts_roots": stage_owner_accepts_roots,
    "registry_refusals": stage_registry_refusals,
    "later_rooms": stage_later_rooms, "later_chat": stage_later_chat, "later_invite": stage_later_invite,
    "claim_portable": stage_claim_portable, "call_again": stage_call_again, "second_away": stage_second_away, "announce_now": stage_announce_now, "roll_further_key": stage_roll_further_key, "leave_room": stage_leave_room, "age_adult": stage_age_adult, "later_invites": stage_later_device_invites, "pending_invite": stage_pending_invite, "pending_invite_later": stage_pending_invite_reaches_later, "later_contact": stage_later_device_contact, "fed_claim_link": stage_fed_claim_link,
}

# scenario → (default topology, stages)
SCENARIOS: Dict[str, Tuple[str, List[str]]] = {
    "claim": ("pair", ["boot", "claim"]),
    "owner_accepts_roots": ("pair", ["boot", "claim", "owner_accepts_roots"]),
    "registry_refusals": ("pair", ["boot", "claim", "registry_refusals"]),
    "contact_request": ("pair-via-canonical", ["boot", "claim", "contact_request", "codes_chat"]),
    "contact_request_away": ("pair-via-canonical", ["boot", "claim", "contact_request_away"]),
    # The contact request, the pair room and a room file, each person linked
    # only to the canonical (the cross-NAT pair's shape on one host).
    "contact_request_file": ("pair-via-canonical", ["boot", "claim", "contact_request", "codes_chat", "room_file"]),
    # The canonical loaded with the rows of many vanished nodes, then two fresh
    # people: contact, chat and a file through it, and what that cost the seat.
    "seat_churn": ("seat-pair", ["boot", "claim", "churn", "arrive", "claim", "contact_request", "codes_chat",
                                 "room_file", "seat_cost"]),
    # CIRISEdge#1117: the same throwaway nodes, then only the question of what
    # the seat still holds in memory for them once they are gone.
    "seat_peer_memory": ("seat-pair", ["boot", "claim", "churn", "seat_memory"]),
    # The same, with the add made by the person's ID alone (no code): the
    # canonical serves the person's announce package on request.
    "contact_request_by_id": ("pair-via-canonical", ["boot", "claim", "contact_request_by_id", "codes_chat", "room_file"]),
    # Accept and type at once (CIRISServer#960): two people linked only through
    # the canonical, as two phones are, and two linked by code alone.
    "seat_gap": ("pair-hidden-via-canonical", ["boot", "claim", "contact_request", "seat_gap"]),
    "seat_gap_codes": ("pair-codes-only", ["boot", "claim", "codes", "seat_gap"]),
    "invite_restart": ("pair-codes-only", ["boot", "claim", "codes", "invite_restart"]),
    "link_flap": ("pair-hidden-droppable", ["boot", "claim", "contact_request", "codes_chat", "link_flap"]),
    "contact": ("pair", ["boot", "claim", "contact"]),
    "chat": ("pair", ["boot", "claim", "chat"]),
    "room_file": ("pair", ["boot", "claim", "chat", "room_file"]),
    "codes_file": ("pair-codes-only", ["boot", "claim", "codes", "codes_chat", "room_file"]),
    "call": ("pair", ["boot", "claim", "chat", "call"]),
    "traces": ("pair", ["boot", "claim", "traces"]),
    "fold": ("fold-pair", ["boot", "claim", "chat", "call"]),
    "fold_announce": ("fold-pair", ["boot", "claim", "announce_now"]),
    "all": ("pair", ["boot", "claim", "contact", "chat", "room_file", "call", "traces"]),
    # Codes are the only link (no canonical, no bootstrap anywhere).
    "codes": ("pair-codes-only", ["boot", "claim", "codes", "codes_chat", "codes_restart"]),
    "names": ("pair-codes-only", ["boot", "claim", "codes", "codes_chat", "names"]),
    "codes3": ("trio-codes-only", ["boot", "claim", "codes", "codes_room3"]),
    "share": ("pair-codes-only", ["boot", "claim", "codes", "codes_chat", "call_open_join", "share"]),
    # Both press call at once: linked by code, and linked only through the canonical.
    "direct_after_accept": ("pair-hidden-via-canonical", ["boot", "claim", "direct_after_accept", "codes_chat"]),
    "relay_cost": ("pair-hidden-via-canonical", ["boot", "claim", "contact_request", "codes_chat", "relay_cost"]),
    "contact_request_unannounced": ("pair-hidden-via-canonical",
                                    ["boot", "claim", "contact_request_unannounced", "codes_chat", "room_file"]),
    "codes_hidden_chat": ("pair-hidden-via-canonical", ["boot", "claim", "codes_both_ways", "codes_chat", "room_file"]),
    "direct_after_accept_unannounced": ("pair-hidden-via-canonical",
                                        ["boot", "claim", "direct_after_accept_unannounced", "codes_chat"]),
    "direct_after_accept_by_id": ("pair-hidden-via-canonical",
                                  ["boot", "claim", "direct_after_accept_by_id", "codes_chat", "room_file"]),
    "call_both": ("pair-codes-only", ["boot", "claim", "codes", "codes_chat", "call_both", "call_after_both"]),
    "call_both_seat": ("pair-via-canonical", ["boot", "claim", "contact_request", "codes_chat", "call_both", "call_after_both"]),
    "call3": ("trio-codes-only", ["boot", "claim", "codes", "codes_room3", "call3"]),
    "add_device": ("new-device", ["boot", "claim", "add_device"]),
    # CIRISServer#976: rooms the person founds AFTER the device joined.
    "add_device_later_rooms": ("new-device", ["boot", "claim", "add_device", "later_rooms"]),
    "add_device_later_chat": ("pair-plus-device", ["boot", "claim", "codes", "add_device", "codes_chat", "later_chat"]),
    # The field shape upgraded: built on an OLD binary, rolled to CIRIS_HARNESS_ROLL_TO.
    "roll_further_key": ("pair-plus-device", ["boot", "claim", "codes", "add_device", "codes_chat", "later_chat",
                                              "roll_further_key"]),
    "add_device_later_invite": ("pair-plus-device", ["boot", "claim", "codes", "add_device", "later_invite"]),
    "add_device_hidden_owner": ("new-device-hidden-owner", ["boot", "claim", "add_device"]),
    "claim_portable": ("new-device", ["boot", "claim", "claim_portable"]),
    "add_device_chat": ("pair-plus-device", ["boot", "claim", "codes", "codes_chat", "add_device"]),
    "fed_claim_link": ("dial-fresh", ["boot", "claim", "fed_claim_link"]),
    "add_device_away": ("pair-plus-device", ["boot", "claim", "codes", "codes_chat", "second_away", "add_device"]),
    # Field 12-11: a person added a second device, THEN a new contact added
    # them by code and opened a chat: refused 409 invitee_has_no_binding_key.
    "age": ("pair", ["boot", "claim", "age_adult"]),
    "leave": ("pair-codes-only", ["boot", "claim", "codes", "codes_chat", "leave_room"]),
    "add_device_then_contact": ("pair-plus-device", ["boot", "claim", "add_device", "later_contact"]),
    # Client dial 12-11 on 0.6.9: the joined device opens the chat itself.
    # CIRISServer#992, the field case: Google before the owner, join by code,
    # the owner session ends, every way back.
    "owner_after_a_day": ("pair-plus-device", ["boot", "claim", "short_sessions", "signin_before_owner", "add_device",
                                               "owner_after_a_day"]),
    "add_device_then_invite": ("pair-plus-device", ["boot", "claim", "add_device", "later_invites"]),
    # CIRISServer#982: an invitation pending when a device joins reaches it.
    "add_device_pending_invite": ("pair-plus-device", ["boot", "claim", "codes", "pending_invite", "add_device",
                                                       "pending_invite_later"]),
    "call_again": ("pair-codes-only", ["boot", "claim", "codes", "codes_chat", "call_again"]),
    "call_restart": ("pair-codes-only", ["boot", "claim", "codes", "codes_chat", "call_pair", "codes_restart", "call_pair"]),
}

PLANS: Dict[str, str] = {
    "boot": "boot the topology, canonical(s) first, every other node bootstrapping to them",
    "claim": "claim each person's node over the console claim; first run ends, /v1/auth/me names the owner",
    "contact": "contacts by own code, by the other's node code, by fed ID (fed ID known red #920)",
    "chat": "A opens a pair room with B (introduced by B's device rows); B accepts; a message each way",
    "room_file": "a 20 KB room file: written and read back on A; pulled by B (known red, edge 47.0.1); "
                 "body+file (known red #922)",
    "call": "A rings (video), B hears it and answers, a video frame crosses; A rings again, B declines busy, A hears it",
    "traces": "the owner-only trace routes on each claimed node",
    "codes": "no node bootstraps to another: each owner announces, every pair exchanges person codes, and each "
             "node must come to hold a link to the other's node by dialling the code's address",
    "seat_gap": "B accepts and at once reads and sends with no wait: never a 404, only success or the retryable "
                "409 community.seating; the held message goes out on retry; A's message from before the seat opens on B",
    "codes_chat": "A opens a chat with B's person with NO introduction; B accepts from the inbox; both read a "
                  "pair chat; a message each way",
    "add_device": "an unclaimed first-run node with no bootstrap joins the owner by the add-device code alone",
    "claim_portable": "an unclaimed node is claimed at federation scope with a portable keyset read in place",
    "call_again": "pressing call just after a call ended (declined, or hung up) opens a new call that rings",
    "call_both": "both members press call inside one second: the room ends with one call, not two (#955)",
    "call_both_seat": "the same, between two nodes linked only through the canonical",
    "call3": "a call of three: the first rings, two answer, and audio from each opens on each other",
    "call_pair": "a call of two in the pair room: each hears the other (run before and after a restart)",
    "share": "in a live call A shares a screen: B's call socket carries the share's start and end events",
    "link_flap": "#961: B's one link to the mesh is cut for 10 to 45 s, four times; A sends through each cut and "
                 "B sends once from inside it; every message opens within 30 s of the link's return, none is lost",
    "invite_restart": "#962: the founder's node is SIGKILLed after inviting; the invitee accepts while it is down "
                      "(leg 1) or was itself down when invited (leg 2); after the restart the invitee is seated "
                      "with nobody reading an inbox, and a message crosses each way",
    "codes_restart": "B's node stops and starts; with no invitation the two nodes link again (boot re-dial) and "
                     "a message crosses each way",
    "codes_room3": "a private room of three linked by codes alone: found, invite, accept, voice, and every "
                   "member's message opens on the other two",
}


def _load_extensions() -> None:
    """Merge what the feature modules under `ext/` register (ext/__init__.py)."""
    import importlib
    import pkgutil
    from . import ext
    for m in sorted(pkgutil.iter_modules(ext.__path__), key=lambda m: m.name):
        mod = importlib.import_module(f"{ext.__name__}.{m.name}")
        STAGES.update(getattr(mod, "STAGES", {}))
        SCENARIOS.update(getattr(mod, "SCENARIOS", {}))
        PLANS.update(getattr(mod, "PLANS", {}))
        topo.BUILTIN.update(getattr(mod, "TOPOLOGIES", {}))


_load_extensions()


def run_stages(mesh: Mesh, args: Any, t: Dict[str, Any], stages: List[str]) -> Record:
    steps = Steps("\n".join(f"{i + 1}. {s}: {PLANS.get(s, s)}" for i, s in enumerate(stages)))
    ctx = Ctx(mesh, args, steps)
    ctx.values["topology"] = t
    broken = None
    for s in stages:
        try:
            STAGES[s](ctx)
        except MeshError as e:
            broken = {"stage": s, "error": str(e)[:1500]}
            steps(f"{s}:BROKEN", verdict="BROKEN", error=str(e)[:600])
            break
    verdict = "BROKEN" if broken else steps.verdict()
    return {"verdict": verdict, "broken": broken, "failures": [f["step"] for f in steps.failures],
            "known_red": [{"step": k["step"], "issue": k["issue"]} for k in steps.known_reds],
            "skipped": [{"step": k["step"], "why": k["why"]} for k in steps.skipped],
            "values": {k: v for k, v in ctx.values.items() if k != "topology"}, "steps": steps.log}
