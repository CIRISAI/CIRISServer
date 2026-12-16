"""Two accord holders sign the pipeline grant, each on their OWN node.

Every node boots on a THROWAWAY trust root minted by `tools/genesis-ceremony
dry-run --rehearsal-keys`. Holder A1 works on alice's node, holder B1 on
bob's. The signed grant is handed to B1 as a file, as at a real ceremony;
the rows themselves travel only over the mesh.

  CIRIS_HARNESS_CEREMONY_TOOL   the genesis-ceremony binary

Asked: does a grant with one voice reach the other node, does the second
voice reach the first, on the same row, and does the owner's acceptance reach
every node.
"""
from __future__ import annotations

import json
import os
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ..mesh import MeshError, Node
from ..scenarios import Ctx

PROJECT = "ciris-verify"
CER = "/v1/ceremony/pipeline"
ARRIVE_S = 90.0
PATTERNS = r"ceremony|grant|refus|voice|waiting"


def _tool(*args: str) -> str:
    tool = os.environ.get("CIRIS_HARNESS_CEREMONY_TOOL", "")
    if not Path(tool).is_file():
        raise MeshError("set CIRIS_HARNESS_CEREMONY_TOOL to the genesis-ceremony binary")
    got = subprocess.run([tool, *args], capture_output=True, text=True, timeout=120)
    if got.returncode != 0:
        raise MeshError(f"genesis-ceremony {args[0]} exited {got.returncode}: {got.stderr[-600:]}")
    return got.stdout


def stage_root(ctx: Ctx) -> None:
    out = Path(ctx.mesh.work) / "root"
    _tool("dry-run", "--out", str(out), "--rehearsal-keys", "--seat", "canonical-1=127.0.0.1:9")
    pkg = out / "package"
    terms = json.loads((pkg / "terms.json").read_text())
    body = {"statements": [p.read_bytes().hex() for p in sorted(pkg.glob("*.cose"))],
            "attestation_root": next(out.glob("*.der")).read_bytes().hex(), "object_id": terms["bundle_object_id"]}
    (out / "v1.json").write_text(json.dumps(body))
    os.environ["CIRIS_TESTING_MODE"] = "true"
    os.environ["CIRIS_REGISTRY_BUILDS"] = "1"  # mounts the ceremony routes and the build registry
    os.environ["CIRIS_TEST_GENESIS_BUNDLE"] = str(out / "v1.json")
    ctx.values["keys"] = out / "rehearsal-keys"
    ctx.step("two_holders:mint", proves="a throwaway trust root whose holders can sign here", root=body["object_id"][:12])


def _pub(ctx: Ctx, who: str) -> Dict[str, str]:
    return json.loads((ctx.values["keys"] / f"{who}.public.json").read_text())


def _sign(ctx: Ctx, who: str, draft: Any, name: str) -> Path:
    d = Path(ctx.mesh.work) / "rows"
    d.mkdir(exist_ok=True)
    (d / f"{name}.draft.json").write_text(json.dumps(draft))
    k = ctx.values["keys"]
    _tool("sign-draft", "--draft", str(d / f"{name}.draft.json"), "--out", str(d / f"{name}.statement"), "--yes",
          "--ed25519-seed", str(k / f"{who}.ed25519.seed"), "--mldsa-secret", str(k / f"{who}.mldsa65.seed"))
    return d / f"{name}.statement"


def _keep(ctx: Ctx, n: Node, f: Path, door: str) -> Optional[str]:
    got = n.must("POST", f"{CER}/statements", {"statements": [f.read_text().strip()], "door": door}, token=None)["results"][0]
    ctx.step(f"two_holders:keep:{f.stem}", on=n.name, row=(got.get("row") or "")[:12], outcome=got.get("outcome"), refused=got.get("refused"))
    if got.get("refused"):
        raise MeshError(f"{n.name} refused {f.stem}: {got['refused']}")
    return got.get("row")


def _arrives(ctx: Ctx, label: str, n: Node, f: Path) -> bool:
    """The exact signed bytes are in the node's own store."""
    import sqlite3
    raw, t0 = bytes.fromhex(f.read_text().strip()), time.monotonic()
    dbs = [p for p in Path(n.home).rglob("*") if p.is_file() and p.suffix in (".db", ".sqlite", ".sqlite3")]
    while time.monotonic() - t0 < ARRIVE_S:
        for p in dbs:
            try:
                c = sqlite3.connect(f"file:{p}?mode=ro", uri=True, timeout=5)
                try:
                    cols = [(r[0], x[1]) for r in c.execute("select name from sqlite_master where type='table' and name like 'ceg_%'").fetchall()
                            for x in c.execute(f"pragma table_info('{r[0]}')").fetchall() if "BLOB" in (x[2] or "").upper()]
                    if any(c.execute(f'select 1 from "{t}" where "{col}" = ? limit 1', (raw,)).fetchone() for t, col in cols):
                        ctx.step(f"two_holders:arrives:{label}", on=n.name, secs=round(time.monotonic() - t0, 1), proves="the signed row crossed the mesh")
                        return True
                finally:
                    c.close()
            except sqlite3.Error:
                pass
        time.sleep(1)
    ctx.step.fail(f"two_holders:arrives_NOT:{label}", f"not in {n.name}'s store after {ARRIVE_S:.0f} s", [n], PATTERNS, stores=len(dbs))
    return False


def stage_grant(ctx: Ctx) -> None:
    a, b = ctx.pair()
    canon = ctx.mesh.canonicals[0]
    owner, pipe, a1, b1 = (_pub(ctx, w) for w in ("owner", "pipeline", "A1", "B1"))

    def draft(n: Node, what: str, body: Dict[str, Any]) -> Any:
        return n.must("POST", f"{CER}/{what}-draft", body, token=None)["draft"]

    for who, k, kind in (("owner", owner, "user"), ("pipeline", pipe, "node")):
        f = _sign(ctx, who, draft(a, "key-record", {"ed25519_pub_hex": k["ed25519_pub_hex"], "mldsa65_pub_hex": k["mldsa65_pub_hex"],
                                                     "identity_type": kind}), f"{who}-record")
        _keep(ctx, a, f, "put")
    binding = _sign(ctx, "owner", draft(a, "binding", {"pipeline": pipe["identity_ref"], "owner": owner["identity_ref"]}), "binding")
    _keep(ctx, a, binding, "owner_binding")
    _keep(ctx, a, _sign(ctx, "pipeline", draft(a, "voice", {"statement": binding.read_text().strip(), "voicer": pipe["identity_ref"]}), "voice"), "voice")

    # A1 on alice's node.
    grant = _sign(ctx, "A1", draft(a, "grant", {"pipeline": pipe["identity_ref"], "project": PROJECT, "holder": a1["identity_ref"]}), "grant")
    row = _keep(ctx, a, grant, "put")
    ok = _arrives(ctx, "one-voice:B1's-node", b, grant) & _arrives(ctx, "one-voice:canonical", canon, grant)

    # B1 on bob's node, over the SAME row (the file A1 handed over).
    second = _sign(ctx, "B1", draft(b, "voice", {"statement": grant.read_text().strip(), "voicer": b1["identity_ref"]}), "grantvoice")
    row2 = _keep(ctx, b, second, "put")
    if row2 != row:
        ctx.step.fail("two_holders:same_row_NOT", "B1 voiced another row than A1's", [b], PATTERNS, a1=row, b1=row2)
    ok &= _arrives(ctx, "second-voice:A1's-node", a, second) & _arrives(ctx, "second-voice:canonical", canon, second)

    acc = _sign(ctx, "owner", draft(a, "acceptance", {"owner": owner["identity_ref"], "grant_row": row}), "acceptance")
    _keep(ctx, a, acc, "voice")
    ok &= _arrives(ctx, "acceptance:B1's-node", b, acc) & _arrives(ctx, "acceptance:canonical", canon, acc)
    if ok:
        ctx.step("two_holders:carried", proves="signed on two nodes, every row of the grant is on every node")
    # Persist reads a grant under the BAKED trust root, which a node on a
    # throwaway root does not hold, so the verdict can't be read here.
    ctx.step.skip("two_holders:granted", "judged under the baked trust root only; tests/ceremony_pipeline.rs reads the verdict")


STAGES = {"two_holder_root": stage_root, "two_holder_grant": stage_grant}
SCENARIOS: Dict[str, Tuple[str, List[str]]] = {
    "two_holders": ("pair", ["two_holder_root", "boot", "claim", "chat", "two_holder_grant"]),
}
PLANS = {
    "two_holder_root": "mint a throwaway trust root with rehearsal keys",
    "two_holder_grant": "two holders sign one pipeline grant on two nodes; every row reaches every node",
}
