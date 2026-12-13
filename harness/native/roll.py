"""The roll rehearsal: canonical first (FSD/SERVER_0_6_HARNESS.md §5).

    python3 -m harness.native roll --binary OLD --roll-to NEW [--topology pair]

1. Boot the topology on OLD, claim it, open the pair room, prove chat both
   ways (and a call unless --no-call) on the all-OLD mesh.
2. Replace binaries one node at a time with NEW, in `topology.roll_order`:
   the canonical(s) FIRST, then everyone else. Each replacement is a clean
   stop (SIGTERM) and a start on the same home and ports.
3. After each replacement, on the mixed mesh:
   - the node came back on the SAME identity (node key from the node code,
     mesh signer from /v1/federation/identity);
   - its owner's session still answers (else a fresh `ciris-server login`,
     recorded);
   - chat still crosses both ways between the two people (a new message
     each way);
   - a call still rings, is answered, carries a frame, and a decline is heard
     (unless --no-call).

Rolling a build to itself (or debug → release) is a valid rehearsal: it
proves the restart path; two different builds also prove the mixed mesh.
"""
from __future__ import annotations

import os
import time
from pathlib import Path
from typing import Tuple, Any, Dict

from . import scenarios as sc
from . import topology as topo
from .mesh import Mesh, MeshError, Node


def _same_session(ctx: sc.Ctx, n: Node) -> None:
    if not n.token:
        return
    st, _ = n.api("GET", "/v1/auth/me")
    if st == 200:
        ctx.step(f"roll:session:{n.name}", proves="the owner's session survived the restart", status=st)
        return
    n.login()
    ctx.step(f"roll:session:{n.name}", note="the session did not survive the restart; a fresh "
             "`ciris-server login` was needed", status_before_login=st, relogin=bool(n.token))


def _chat_both_ways(ctx: sc.Ctx, label: str) -> None:
    a, b = ctx.pair()
    room = ctx.values["room"]
    for src, dst in ((a, b), (b, a)):
        sc.deliver(ctx, src, dst, room, f"{label} {src.name} to {dst.name} {os.urandom(3).hex()}",
                   ctx.args.arrive_wait, label=f"@{label}")


def roll(mesh: Mesh, args: Any, t: Dict[str, Any]) -> Dict[str, Any]:
    new = Path(args.roll_to).resolve()
    if not new.is_file():
        raise MeshError(f"no binary at {new}")
    order = topo.roll_order(t)
    folds = {n["id"] for n in t["nodes"] if n.get("fold")}
    plan = (f"boot {t.get('name')} on OLD {mesh.binary}; claim; pair room; chat both ways"
            f"{'' if args.no_call else '; a call'}\n"
            f"replace, one at a time, with NEW {new}: {' → '.join(order)} (canonical first)\n"
            "after each: same identity, session, chat both ways"
            f"{'' if args.no_call else ', a call (ring, answer, frame, decline)'}")
    steps = sc.Steps(plan)
    ctx = sc.Ctx(mesh, args, steps)
    ctx.values["topology"] = t
    broken = None
    rolled = []
    try:
        sc.stage_boot(ctx)
        sc.stage_claim(ctx)
        sc.stage_chat(ctx)
        if not args.no_call:
            sc.stage_call(ctx, label="@all-old")
        for name in order:
            n = mesh.nodes[name]
            if name in folds:
                steps.skip(f"roll:{name}", "a fold node runs the wheel, not a binary: the roll replaces binaries")
                continue
            before = n.identity()
            t0 = time.monotonic()
            code = n.stop()
            n.binary = new
            secs = n.start(health_timeout=args.ready_wait)
            after = n.identity()
            same = before == after and bool(after["node_key_id"])
            rolled.append(name)
            steps(f"roll:{name}", proves="the node restarts on NEW on the same home, the same identity",
                  canonical=n.canonical, exit_code=code, down_and_up_secs=round(time.monotonic() - t0, 1),
                  health_secs=secs, same_identity=same, before=before, after=after,
                  mesh=[f"{x.name}:{'NEW' if x.name in rolled else 'OLD'}" for x in mesh.nodes.values()])
            if not same:
                steps.fail(f"roll:identity_NOT:{name}", "the node came back on a different identity", [n],
                           r"identity|key|seed|keyring")
            _same_session(ctx, n)
            label = f"after-{name}"
            _chat_both_ways(ctx, label)
            if not args.no_call:
                persons_rolled = [x for x in rolled if not mesh.nodes[x].canonical]
                if persons_rolled:
                    # #925: after a person's node restarts, a new call never connects.
                    def call_probe(label: str = label) -> Tuple[bool, Any]:
                        sub = sc.Steps(f"call probe {label}")
                        sub_ctx = sc.Ctx(mesh, args, sub)
                        sub_ctx.values = ctx.values
                        sc.stage_call(sub_ctx, label=f"@{label}")
                        return not sub.failures, [f["step"] for f in sub.failures]
                    steps.known_red(f"roll:call@{label}", "CIRISServer#925", call_probe,
                                    [mesh.nodes[x] for x in persons_rolled])
                else:
                    sc.stage_call(ctx, label=f"@{label}")
    except MeshError as e:
        broken = {"error": str(e)[:1500]}
        steps("roll:BROKEN", verdict="BROKEN", error=str(e)[:600])
    verdict = "BROKEN" if broken else steps.verdict()
    return {"verdict": verdict, "broken": broken, "rolled": rolled, "order": order,
            "old": str(mesh.binary), "new": str(new),
            "failures": [f["step"] for f in steps.failures],
            "known_red": [{"step": k["step"], "issue": k["issue"]} for k in steps.known_reds],
            "skipped": [{"step": k["step"], "why": k["why"]} for k in steps.skipped],
            "values": {k: v for k, v in ctx.values.items() if k != "topology"}, "steps": steps.log}
