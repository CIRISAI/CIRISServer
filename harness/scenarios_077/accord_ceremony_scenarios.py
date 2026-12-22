"""A later trust root that seats a second serve node, through the node's routes
(CIRISServer 0.7.7, #1052; the rehearsal of #1045).

Every node boots on a THROWAWAY trust root minted by `tools/genesis-ceremony
dry-run --rehearsal-keys` (its holders' keys exist only in this run's work
folder), through the test-anchor hook CIRIS_TEST_GENESIS_BUNDLE. The first
version seats canonical-1 only. canonical-2 runs beside it, unseated.

  CIRIS_HARNESS_CEREMONY_TOOL   the genesis-ceremony binary (for the mint)

The steps, each through a served route, as the app would drive them:

1. canonical-2 signs its own seat rows (`POST /v1/ceremony/pipeline/seat-drafts`,
   its owner's session).
2. canonical-1's owner proposes the successor from them
   (`POST /v1/accord/canonical/propose`).
3. Every holder reads it as pending (`GET /v1/accord/canonical/pending`).
4. Holder A1 takes its voice draft (`POST /v1/accord/canonical/voice-draft`),
   signs the answer as it came with its rehearsal seeds (`genesis-ceremony
   sign-draft`, the real run differs only in the signer), and gives it
   (`POST /v1/accord/canonical/cosign`): HELD short, still pending, NOT in
   force.
5. Holder B1 does the same: the count is met and canonical-1 imports it; its
   lineage head is the successor and seats canonical-2.

Also asked: no other node is handed the successor by canonical-1 (a node
never sends a later trust root to a peer, the lesson of 2026-12-20).
"""
from __future__ import annotations

import json
import os
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple

from ciris_harness.server.mesh import MeshError, Node
from ciris_harness.server.scenarios import Ctx

CAN = "/v1/accord/canonical"
SPREAD_S = 30.0
PATTERNS = r"accord|trust root|ceremony|refus|held|successor"


def _tool(*args: str) -> str:
    tool = os.environ.get("CIRIS_HARNESS_CEREMONY_TOOL", "")
    if not Path(tool).is_file():
        raise MeshError("set CIRIS_HARNESS_CEREMONY_TOOL to the genesis-ceremony binary")
    got = subprocess.run([tool, *args], capture_output=True, text=True, timeout=120)
    if got.returncode != 0:
        raise MeshError(f"genesis-ceremony {args[0]} exited {got.returncode}: {got.stderr[-600:]}")
    return got.stdout


def _tool_is_current() -> None:
    """The tool must be built from this tree (0.7.7): an older one reads only
    a bare row draft, so it stops on the node's voice-draft answer with "the
    draft has no protected", and cannot sign a later trust root's voice at
    all. Its usage text names the new form; checked before anything runs."""
    tool = os.environ.get("CIRIS_HARNESS_CEREMONY_TOOL", "")
    if not Path(tool).is_file():
        raise MeshError("set CIRIS_HARNESS_CEREMONY_TOOL to the genesis-ceremony binary")
    got = subprocess.run([tool, "sign-draft"], capture_output=True, text=True, timeout=30)
    if "canonical/voice-draft" not in (got.stderr + got.stdout):
        raise MeshError(f"{tool} is older than 0.7.7 (its sign-draft does not take a node's voice-draft answer): "
                        "build tools/genesis-ceremony from this tree")


def stage_root(ctx: Ctx) -> None:
    """Mint a throwaway v1 that seats canonical-1 only, with rehearsal keys."""
    _tool_is_current()
    out = Path(ctx.mesh.work) / "root"
    _tool("dry-run", "--out", str(out), "--rehearsal-keys", "--seat", "canonical-1=127.0.0.1:9")
    pkg = out / "package"
    terms = json.loads((pkg / "terms.json").read_text())
    body = {"statements": [p.read_bytes().hex() for p in sorted(pkg.glob("*.cose"))],
            "attestation_root": next(out.glob("*.der")).read_bytes().hex(), "object_id": terms["bundle_object_id"]}
    (out / "v1.json").write_text(json.dumps(body))
    os.environ["CIRIS_TESTING_MODE"] = "true"
    os.environ["CIRIS_TEST_GENESIS_BUNDLE"] = str(out / "v1.json")
    ctx.values["keys"] = out / "rehearsal-keys"
    ctx.values["v1"] = terms["bundle_object_id"]
    ctx.step("accord_ceremony:mint", proves="a throwaway trust root whose holders can sign here", v1=body["object_id"][:12])


def _heads(n: Node) -> List[str]:
    st, h = n.api("GET", "/v1/trust-root/lineage-head", token=None)
    h = h if isinstance(h, dict) else {}
    return [str(x.get("object_id")) for x in h.get("heads") or []]


def _head(n: Node) -> str:
    st, h = n.api("GET", "/v1/trust-root/lineage-head", token=None)
    return str((h if isinstance(h, dict) else {}).get("head") or "")


def _canonicals(ctx: Ctx) -> Tuple[Node, Node]:
    by = {n.name: n for n in ctx.mesh.canonicals}
    if "canonical-1" not in by or "canonical-2" not in by:
        raise MeshError(f"this scenario runs on pair-two-canonicals; the canonicals here are {sorted(by)}")
    return by["canonical-1"], by["canonical-2"]


def _holder(ctx: Ctx, who: str) -> Dict[str, str]:
    return json.loads((ctx.values["keys"] / f"{who}.public.json").read_text())


def _sign(ctx: Ctx, who: str, answer: Any, name: str) -> str:
    """Sign the node's voice-draft answer AS IT CAME with the holder's
    rehearsal seeds through `genesis-ceremony sign-draft`, the tool a holder
    signs with on a token (0.7.7): the real run differs only in the signer."""
    d = Path(ctx.mesh.work) / "voices"
    d.mkdir(exist_ok=True)
    (d / f"{name}.answer.json").write_text(json.dumps(answer))
    k = ctx.values["keys"]
    _tool("sign-draft", "--draft", str(d / f"{name}.answer.json"), "--out", str(d / f"{name}.statement"), "--yes",
          "--ed25519-seed", str(k / f"{who}.ed25519.seed"), "--mldsa-secret", str(k / f"{who}.mldsa65.seed"))
    return (d / f"{name}.statement").read_text().strip()


def stage_seat_rows(ctx: Ctx) -> None:
    """canonical-2 signs its own two rows, asked by its owner."""
    _, c2 = _canonicals(ctx)
    # The hint is signed, not dialled here: any loopback address reads.
    port = int(getattr(c2, "port", 0) or 9)
    rows = c2.must("POST", "/v1/ceremony/pipeline/seat-drafts",
                   {"dial_hints": [{"kind": "tcp", "host": "127.0.0.1", "port": port}]})
    if rows.get("binding_check") != "ok" or not rows.get("later_bundle"):
        ctx.step.fail("accord_ceremony:seat_rows_NOT", "the seat's rows do not read as a later seat", [c2], PATTERNS, rows=str(rows)[:300])
        raise MeshError("seat rows")
    ctx.values["seat"] = rows["seat"]
    ctx.values["seat_rows"] = [{"record": rows["record"]["statement"], "binding": rows["binding"]["statement"]}]
    ctx.step("accord_ceremony:seat_rows", on=c2.name, seat=rows["seat"][-12:], proves="the new seat signed its rows on its own node")


def stage_propose(ctx: Ctx) -> None:
    c1, _ = _canonicals(ctx)
    p = c1.must("POST", f"{CAN}/propose", {"seats": ctx.values["seat_rows"]})
    oid = p["proposal"]["object_id"]
    ctx.values["v2"] = oid
    ok = p.get("state") == "proposed" and ctx.values["seat"] in (p.get("serve_nodes") or [])
    ctx.step("accord_ceremony:proposed", on=c1.name, ok=ok, v2=oid[:12], needed=p.get("voices_needed"),
             proves="the successor is built and checked on the node")
    if not ok:
        ctx.step.fail("accord_ceremony:proposed_NOT", "the proposal does not seat the new node", [c1], PATTERNS, body=str(p)[:300])
    pend = c1.must("GET", f"{CAN}/pending", token=None)["pending"]
    mine = [x for x in pend if x.get("object_id") == oid]
    ctx.step("accord_ceremony:pending", on=c1.name, listed=len(mine), state=mine[0].get("state") if mine else None,
             proves="every holder reads the unsigned payload as a pending proposal")
    if not mine or not mine[0].get("payload"):
        ctx.step.fail("accord_ceremony:pending_NOT", "the proposal is not listed with its payload", [c1], PATTERNS, pending=str(pend)[:300])


def _voice(ctx: Ctx, n: Node, who: str) -> Dict[str, Any]:
    oid = ctx.values["v2"]
    holder = _holder(ctx, who)["identity_ref"]
    d = n.must("POST", f"{CAN}/voice-draft", {"object_id": oid, "holder": holder}, token=None)
    statement = _sign(ctx, who, d, f"v2-{who}")
    return n.must("POST", f"{CAN}/cosign", {"object_id": oid, "statement": statement}, token=None)


def stage_first_voice(ctx: Ctx) -> None:
    c1, _ = _canonicals(ctx)
    got = _voice(ctx, c1, "A1")
    held = got.get("state") == "held_short"
    not_in_force = _head(c1) != ctx.values["v2"]
    ctx.step("accord_ceremony:one_voice", on=c1.name, state=got.get("state"), held=got.get("voices_held"),
             needed=got.get("voices_needed"), head=_head(c1)[:12],
             proves="one holder's voice is held short of the count and places nothing")
    if not (held and not_in_force):
        ctx.step.fail("accord_ceremony:one_voice_NOT", "one voice should hold the successor short and leave v1 in force", [c1],
                      PATTERNS, answer=str(got)[:300])
    pend = c1.must("GET", f"{CAN}/pending", token=None)["pending"]
    st = [x.get("state") for x in pend if x.get("object_id") == ctx.values["v2"]]
    ctx.step("accord_ceremony:still_pending", on=c1.name, states=st)
    if st != ["held_short"]:
        ctx.step.fail("accord_ceremony:still_pending_NOT", "the held successor is not listed once, as held short", [c1], PATTERNS, states=st)


def stage_second_voice(ctx: Ctx) -> None:
    c1, _ = _canonicals(ctx)
    got = _voice(ctx, c1, "B1")
    imported = got.get("state") == "imported" and _head(c1) == ctx.values["v2"]
    ctx.step("accord_ceremony:imported", on=c1.name, state=got.get("state"), serve_nodes=got.get("serve_nodes"),
             head=_head(c1)[:12], proves="the count is met and the node imports the successor")
    if not imported or ctx.values["seat"] not in (got.get("serve_nodes") or []):
        ctx.step.fail("accord_ceremony:imported_NOT", "the second voice did not put the successor in force with the new seat",
                      [c1], PATTERNS, answer=str(got)[:300])


def stage_not_sent(ctx: Ctx) -> None:
    """No node is handed v2 by canonical-1: a successor travels by release."""
    c1, _ = _canonicals(ctx)
    oid = ctx.values["v2"]
    others = [n for n in ctx.mesh.nodes.values() if n.name != c1.name]
    got: Dict[str, float] = {}
    t0 = time.monotonic()
    while time.monotonic() - t0 < SPREAD_S:
        for n in others:
            if n.name not in got and oid in _heads(n):
                got[n.name] = round(time.monotonic() - t0, 1)
        time.sleep(2)
    ctx.step("accord_ceremony:not_sent", received=got, watched_s=SPREAD_S)
    for n in others:
        if n.name in got:
            ctx.step.fail(f"accord_ceremony:sent_NOT:{n.name}", "a peer was handed the successor", [n], PATTERNS)


STAGES = {
    "accord_ceremony_root": stage_root,
    "accord_ceremony_seat_rows": stage_seat_rows,
    "accord_ceremony_propose": stage_propose,
    "accord_ceremony_first_voice": stage_first_voice,
    "accord_ceremony_second_voice": stage_second_voice,
    "accord_ceremony_not_sent": stage_not_sent,
}
SCENARIOS: Dict[str, Tuple[str, List[str]]] = {
    "accord_later_root": ("pair-two-canonicals", [
        "accord_ceremony_root", "boot", "claim",
        "accord_ceremony_seat_rows", "accord_ceremony_propose",
        "accord_ceremony_first_voice", "accord_ceremony_second_voice", "accord_ceremony_not_sent",
    ]),
}
PLANS = {
    "accord_ceremony_root": "mint a throwaway trust root that seats canonical-1, with rehearsal keys",
    "accord_ceremony_seat_rows": "canonical-2 signs its seat rows, asked by its owner",
    "accord_ceremony_propose": "canonical-1's owner proposes the successor; it is pending with its payload",
    "accord_ceremony_first_voice": "A1's voice is held short; v1 stays in force",
    "accord_ceremony_second_voice": "B1's voice meets the count; canonical-1 imports v2, which seats canonical-2",
    "accord_ceremony_not_sent": "no other node is handed v2",
}
