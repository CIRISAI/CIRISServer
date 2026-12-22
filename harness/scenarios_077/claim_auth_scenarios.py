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

Load with `ciris-harness server <name> --scenarios harness/scenarios_077`.
"""
from __future__ import annotations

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


STAGES = {
    "reset_stays_unclaimed": stage_reset_stays_unclaimed,
}

SCENARIOS = {
    "reset_stays_unclaimed": ("new-device", ["boot", "claim", "add_device", "reset_stays_unclaimed"]),
}
