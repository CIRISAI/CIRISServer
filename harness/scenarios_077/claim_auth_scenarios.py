"""After a Reset the device stays unclaimed until somebody claims it (0.7.7,
package claim-auth, CIRISServer#1092).

The owner's ruling (2026-12-22): Reset takes the person back through
first-time setup with the node key kept; Wipe clears everything. On 0.7.6 a
reset node read as owned again within a minute, because the owner's binding
of its key came back over the mesh from the person's other nodes.

- `reset_stays_unclaimed` (Start over): the node names
  `node:reset-ends-ownership` in its conformance features; alice claims her node and adds a second device
  (the built-in `add_device`, so a second node of hers holds her rows). She
  resets the first node with her session: the answer must say
  `ownership: "ended"`. The node restarts; for more than two minutes, with
  her second device up, it must read UNCLAIMED (`GET /v1/setup/status`
  `is_first_run: true`, `GET /v1/setup/owned-nodes` `owner: null`), and her
  second device no longer lists it among her devices (the end reached it).
  Then she claims it again and owns it.

- `reset_alone` and `reset_alone_announced`: a device with NO other node to
  ask, never announced or announced before the reset. On 0.7.6 the claim that
  follows a reset was refused for as long as nobody handed the person's key
  record back, so here it never worked. Set up, reset and set up again with
  the calls the first-run wizard makes (`POST /v1/self/identity`, `POST
  /v1/setup/claim-remote`), under the same name: the FIRST claim after the
  restart must be taken, by the same person.

- `reset_keeps_contacts_elsewhere` (round 5) on `pair-plus-device`: alice
  and bob are contacts with a pair chat, alice adds her phone; she starts over
  on her first device, it stays unclaimed, she claims it again as herself;
  for 150 s (`CIRIS_HARNESS_CONTACT_HOLD_S`, past the 2-minute window an end
  that may be half of a reset is held back) her phone must still list bob,
  and then it messages him and he reads it.

Load with `ciris-harness server <name> --scenarios harness/scenarios_077`.
"""
from __future__ import annotations

import json
import os
import time
from typing import Any, Dict, Optional

from ciris_harness.server.mesh import MeshError, Node, wait_for
from ciris_harness.server.scenarios import Ctx

# 0.7.6 read as owned again after 56 s; past two minutes is the ruling's bar.
UNCLAIMED_HOLD_S = float(os.environ.get("CIRIS_HARNESS_RESET_HOLD_S", "130"))


def _owner(n: Node) -> Optional[str]:
    st, body = n.api("GET", "/v1/setup/owned-nodes", token=None)
    if st != 200 or not isinstance(body, dict):
        return "<unread>"
    data = body.get("data", body)
    return data.get("owner") if isinstance(data, dict) else "<unread>"


def _listed(n: Node) -> list:
    """The node keys `n`'s owner owns, as `n` reads them (`owned-nodes`)."""
    st, body = n.api("GET", "/v1/setup/owned-nodes", token=None)
    if st != 200 or not isinstance(body, dict):
        return ["<unread>"]
    data = body.get("data", body)
    return [x.get("key_id") for x in (data.get("nodes") or [])] if isinstance(data, dict) else ["<unread>"]


def _first_run(n: Node) -> Any:
    return n.setup_status().get("is_first_run")


def stage_reset_stays_unclaimed(ctx: Ctx) -> None:
    owner = next(n for n in ctx.mesh.people if n.token)
    others = [n for n in ctx.mesh.nodes.values() if n is not owner]
    person = owner.person
    node_key = owner.node_code().get("key_id")
    ctx.step("reset:before", proves="the node is claimed by the person", owner=_owner(owner), person=person,
             second_nodes=[n.name for n in others])
    st, conf = owner.api("GET", "/v1/federation/conformance", token=None)
    feats = ((conf or {}).get("data", conf) or {}).get("features", []) if isinstance(conf, dict) else []
    ctx.step("reset:feature", proves="the node names node:reset-ends-ownership before the press",
             named="node:reset-ends-ownership" in feats)
    if "node:reset-ends-ownership" not in feats:
        ctx.step.fail("reset:feature_NOT", "the node does not name node:reset-ends-ownership", [owner],
                      r"conformance", features=feats)
        raise MeshError(f"features: {feats}")
    st, body = owner.api("POST", "/v1/system/data/reset-account", {"confirm": True})
    data: Dict[str, Any] = (body or {}).get("data", {}) if isinstance(body, dict) else {}
    ctx.step("reset:asked", proves="the owner's reset is taken and ends the owner's binding", status=st,
             ownership=data.get("ownership"), ended=data.get("owner_bindings_ended"),
             not_ended=data.get("ownership_not_ended"))
    if st != 200 or data.get("ownership") != "ended":
        ctx.step.fail("reset:ownership_NOT_ended", "the reset did not end the owner's binding", [owner],
                      r"owner binding|ownership", seen=str(body)[:400])
        raise MeshError(f"reset: {st} {body}")
    # The process exits after answering; start it again.
    owner.stop()
    took = owner.start()
    owner.token = ""
    ctx.step("reset:restarted", proves="the node starts again after the reset", seconds=took)

    t0 = time.monotonic()
    seen = []
    while time.monotonic() - t0 < UNCLAIMED_HOLD_S:
        o, fr = _owner(owner), _first_run(owner)
        seen.append((round(time.monotonic() - t0), o, fr))
        if o not in (None,) or fr is not True:
            ctx.step.fail("reset:owned_again", "the reset node read as owned again with nobody claiming",
                          [owner, *others], r"owner|claim", seen=str(seen[-5:]))
            raise MeshError(f"owned again after {seen[-1][0]} s: owner={o!r} first_run={fr!r}")
        time.sleep(10)
    ctx.step("reset:stays_unclaimed", proves="unclaimed for more than two minutes with the person's other node up",
             held_s=round(time.monotonic() - t0), samples=len(seen))
    # The end reached her other device: it no longer lists this one as hers.
    for other in others:
        listed = _listed(other)
        ctx.step("reset:other_device_lets_go", proves="the person's other device no longer lists the reset device",
                 other=other.name, still_listed=node_key in listed)
        if node_key in listed:
            ctx.step.fail("reset:other_device_still_lists", "the person's other device still lists the reset device",
                          [owner, other], r"owner binding|revocation", listed=listed)
            raise MeshError(f"{other.name} still lists {node_key}")

    owner.claim()
    got = wait_for(f"{owner.name} owner after the new claim", lambda: _owner(owner) or None, 60)
    ctx.step("reset:claimed_again", proves="the person claims the node again and owns it", owner=got,
             same_person=(got == person))
    if got != person:
        ctx.step.fail("reset:claim_NOT", "the new claim did not make the person the owner", [owner], r"claim",
                      owner=got, person=person)
        raise MeshError(f"owner after the claim: {got!r}, wanted {person!r}")


# Throwaway values for a node that lives only in the harness's work directory.
WIZARD_NAME = "gate"
WIZARD_PASSWORD = "harness-only-pass-1"


def _wizard_mint(n: Node) -> Any:
    """Wizard step 1. 409 `self_identity.alias_held` after a reset: the key was kept."""
    return n.api("POST", "/v1/self/identity", {"backend": "software", "label": WIZARD_NAME}, token=None)


def _wizard_claim(n: Node) -> Any:
    """Wizard step 2, ONCE: no retry, the first answer is the one that counts."""
    pin_file = wait_for(f"{n.name} claim_pin_file", lambda: n.setup_status().get("claim_pin_file"), 90)
    with open(pin_file, encoding="utf-8") as f:
        pin = f.read().strip()
    return n.api("POST", "/v1/setup/claim-remote", {
        "node_code": n.node_code()["code"], "claim_pin": pin, "cohort_scope": "self", "target_url": n.url,
        "owner_username": WIZARD_NAME, "owner_password": WIZARD_PASSWORD}, token=None, timeout=120.0)


def _wizard_sign_in(n: Node) -> int:
    st, body = n.api("POST", "/v1/auth/login", {"username": WIZARD_NAME, "password": WIZARD_PASSWORD}, token=None)
    data = body.get("data", body) if isinstance(body, dict) else {}
    n.token = (data.get("access_token") if isinstance(data, dict) else "") or ""
    return st


def _reason(body: Any) -> Any:
    return body.get("reason_id") or str(body)[:300] if isinstance(body, dict) else str(body)[:300]


def _reset_alone(ctx: Ctx, announced: bool) -> None:
    n = next(iter(ctx.mesh.nodes.values()))
    st, body = _wizard_mint(n)
    ctx.step("alone:mint", proves="the wizard makes the person's key", status=st)
    if st != 200:
        raise MeshError(f"mint: {st} {_reason(body)}")
    st, body = _wizard_claim(n)
    person = _owner(n)
    signed_in = _wizard_sign_in(n)
    ctx.step("alone:claimed", proves="the wizard's claim makes the person the owner", status=st, owner=person,
             sign_in=signed_in)
    if st != 200 or person in (None, "<unread>") or not n.token:
        raise MeshError(f"first claim: {st} {_reason(body)} owner={person!r} sign-in={signed_in}")
    if announced:
        st, body = n.api("POST", "/v1/federation/announce", {})
        ctx.step("alone:announced", proves="the node was announced before the reset", status=st)
        if st not in (200, 201):
            raise MeshError(f"announce: {st} {_reason(body)}")
    st, body = n.api("POST", "/v1/system/data/reset-account", {"confirm": True})
    ctx.step("alone:reset", proves="the owner's reset is taken", status=st)
    if st != 200:
        raise MeshError(f"reset: {st} {_reason(body)}")
    n.stop()
    n.token = ""
    took = n.start()
    ctx.step("alone:restarted", proves="unclaimed after the reset", seconds=took, owner=_owner(n),
             first_run=_first_run(n))
    if _owner(n) is not None or _first_run(n) is not True:
        ctx.step.fail("alone:NOT_unclaimed", "the reset node is not in first run", [n], r"owner|claim")
        raise MeshError(f"after the reset: owner={_owner(n)!r} first_run={_first_run(n)!r}")

    st, body = _wizard_mint(n)
    ctx.step("alone:same_name", proves="the kept key answers to the same name", status=st, reason=_reason(body))
    t0 = time.monotonic()
    st, body = _wizard_claim(n)
    got = _owner(n)
    ctx.step("alone:first_claim", proves="the FIRST claim after the reset is taken, with nobody to ask", status=st,
             owner=got, same_person=(got == person), seconds=round(time.monotonic() - t0, 1))
    if st != 200 or got != person:
        ctx.step.fail("alone:claim_NOT", "the claim after a reset was refused or named somebody else", [n],
                      r"claim|key.record|binding", status=st, reason=_reason(body), owner=got, person=person)
        raise MeshError(f"claim after the reset: {st} {_reason(body)} owner={got!r}, wanted {person!r}")
    signed_in = _wizard_sign_in(n)
    ctx.step("alone:sign_in", proves="the owner signs in again", status=signed_in)
    if signed_in != 200 or not n.token:
        raise MeshError(f"sign-in after the new claim: {signed_in}")


def stage_reset_alone(ctx: Ctx) -> None:
    _reset_alone(ctx, announced=False)


def stage_reset_alone_announced(ctx: Ctx) -> None:
    _reset_alone(ctx, announced=True)


def _lists(n: Node, person: Optional[str]) -> bool:
    st, body = n.api("GET", "/v1/contacts")
    return st == 200 and bool(person) and person in json.dumps(body)


def stage_reset_keeps_contacts_elsewhere(ctx: Ctx) -> None:
    """Round 5 (CIRISServer#1092): Start over of ONE of alice's devices is not
    alice removing her contacts. After she claims it again as herself, her
    other device still lists bob, past the 2-minute window in which an end that
    may be half of a reset is held back, and can still message him."""
    owner, new, room = ctx.values.get("device_owner"), ctx.values.get("device_new"), ctx.values.get("room")
    if not owner or not new or not new.token or not room:
        ctx.step.fail("keep_contacts:no_device_NOT", "this stage follows codes_chat and add_device", [])
        raise MeshError("needs device_owner, device_new and room")
    bob = next(p for p in ctx.mesh.people if p.token and p is not owner and p is not new)
    person = owner.person
    wait_for(f"{new.name} to list {bob.name}", lambda: _lists(new, bob.person) or None, 120)
    ctx.step("keep_contacts:before", proves="alice's second device lists bob before the reset", listed=True)

    st, body = owner.api("POST", "/v1/system/data/reset-account", {"confirm": True})
    data = (body or {}).get("data", {}) if isinstance(body, dict) else {}
    ctx.step("keep_contacts:reset", proves="alice starts over on her first device", status=st,
             ownership=data.get("ownership"))
    if st != 200:
        raise MeshError(f"reset: {st} {body}")
    owner.stop()
    owner.token = ""
    owner.start()
    t0 = time.monotonic()
    while time.monotonic() - t0 < 30:
        if _owner(owner) is not None or _first_run(owner) is not True:
            ctx.step.fail("keep_contacts:owned_again", "the reset device read as owned with nobody claiming", [owner],
                          r"owner|claim")
            raise MeshError("owned again after the reset")
        time.sleep(5)
    ctx.step("keep_contacts:unclaimed", proves="the reset device stays unclaimed")

    owner.claim()
    got = wait_for(f"{owner.name} owner after the new claim", lambda: _owner(owner) or None, 60)
    ctx.step("keep_contacts:claimed_again", proves="alice claims it again as herself", same_person=(got == person))
    if got != person:
        raise MeshError(f"owner after the claim: {got!r}, wanted {person!r}")

    hold = float(os.environ.get("CIRIS_HARNESS_CONTACT_HOLD_S", "150"))
    t0 = time.monotonic()
    while time.monotonic() - t0 < hold:
        if not _lists(new, bob.person):
            ctx.step.fail("keep_contacts:dropped", "alice's other device dropped bob after the reset of one device",
                          [owner, new], r"contact|ended|withdraw")
            raise MeshError(f"{new.name} no longer lists {bob.name} after {round(time.monotonic() - t0)} s")
        time.sleep(10)
    ctx.step("keep_contacts:still_listed", proves="alice's other device still lists bob past the race window",
             held_s=round(time.monotonic() - t0))

    words = f"after a reset elsewhere {os.urandom(3).hex()}"
    st, sent = new.say(room, words)
    ctx.step("keep_contacts:post", proves="alice's other device can still message bob", status=st)
    if st not in (200, 201):
        raise MeshError(f"post: {st} {sent}")
    try:
        wait_for(f"{bob.name} to read the message", lambda: any(
            m.get("body") == words for m in bob.messages(room)) or None, 120)
    except MeshError:
        ctx.step.fail("keep_contacts:not_read", "bob did not receive the message from alice's other device",
                      [new, bob], r"chat|rooms")
        raise
    ctx.step("keep_contacts:read", proves="bob reads it")


TOPOLOGIES = {
    # One device and nothing else: no canonical, no peer, no second device.
    "alone": {"nodes": [{"id": "alice", "claim": False}]},
}

STAGES = {
    "reset_stays_unclaimed": stage_reset_stays_unclaimed,
    "reset_alone": stage_reset_alone,
    "reset_alone_announced": stage_reset_alone_announced,
    "reset_keeps_contacts_elsewhere": stage_reset_keeps_contacts_elsewhere,
}

SCENARIOS = {
    "reset_alone": ("alone", ["boot", "reset_alone"]),
    "reset_alone_announced": ("alone", ["boot", "reset_alone_announced"]),
    "reset_stays_unclaimed": ("new-device", ["boot", "claim", "add_device", "reset_stays_unclaimed"]),
    "reset_keeps_contacts_elsewhere": ("pair-plus-device", ["boot", "claim", "codes", "codes_chat", "add_device",
                                                            "reset_keeps_contacts_elsewhere"]),
}
