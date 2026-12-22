"""A node reports its own files against its registered build (CIRISServer#1091).

`GET /v1/system/verify-status` carries a `manifest` object: the project, the
version, the target this build names itself by, the one word for the app
(`verified`, `mismatch`, `not_registered`, `waiting`, `not_checkable`),
Verify's own tokens for the tree row and its approval, and Verify's counts
on the files. This scenario boots one node from an INSTALLED WHEEL (the
`fold` node, as agent 3.0 boots it) and one from the binary, and reads what
each says:

- `self_manifest`: each node's first check ends within its delay; the wheel
  names a `wheel-` target and says where its library was loaded from (inside
  `ciris_server/`), the binary a `binary-` target; neither claims a pass
  (the harness genesis grants no pipeline, so nothing is registered:
  `not_registered`, never `verified`), and `registry_ok` and
  `file_integrity_ok` are false; this device may ask for a fresh check and
  gets the same answer with the paths; the node's log has a line for each
  check that ended.

What the harness lacks to show `verified` and `mismatch` on a real install:
its nodes boot on the release's baked genesis, whose holders are real people,
so no pipeline grant for `ciris-server` can be minted in a run, and no tree
can be registered for the wheel under test. `tests/self_manifest.rs` covers
those on persist's test genesis. A harness that could boot a node on a test
genesis from an installed wheel (or a `test-anchor` wheel) could register the
wheel's own tree with `ciris-build-sign register-edition2 --approve` and then
change one byte of an installed file.
"""
from __future__ import annotations

from typing import Any, Dict, List, Tuple

from ciris_harness.server.mesh import MeshError, Node, wait_for
from ciris_harness.server.scenarios import Ctx

PATTERNS = r"self manifest|verify-status|ERROR|WARN"
# The first check waits 30 s after the start (src/self_manifest.rs FIRST_DELAY).
FIRST_CHECK_WITHIN_S = 120.0
STATES = {"verified", "mismatch", "not_registered", "waiting", "not_checkable"}


def _status(n: Node) -> Dict[str, Any]:
    st, body = n.api("GET", "/v1/system/verify-status", token=None)
    if st != 200 or not isinstance(body, dict):
        raise MeshError(f"{n.name}: verify-status answered {st}: {str(body)[:300]}")
    return body.get("data") or {}


def _checked(n: Node) -> Dict[str, Any]:
    m = _status(n).get("manifest") or {}
    return m if m.get("checked_at") else {}


def stage_self_manifest(ctx: Ctx) -> None:
    nodes: List[Node] = list(ctx.mesh.nodes)
    if not any(n.fold for n in nodes):
        raise MeshError("this stage needs a node booted from the installed wheel (`fold`); use fold-codes-only")
    for n in nodes:
        m = wait_for(f"{n.name}'s first check of its own files", lambda n=n: _checked(n), FIRST_CHECK_WITHIN_S)
        data = _status(n)
        kind = "wheel-" if n.fold else "binary-"
        ctx.step(f"manifest:{n.name}", proves="the node checked its own files once after its start, without being asked",
                 state=m.get("state"), reason_id=m.get("reason_id"), target=m.get("target"),
                 standing=m.get("standing"), approval=m.get("approval"))
        if m.get("project") != "ciris-server" or not str(m.get("target", "")).startswith(kind):
            ctx.step.fail(f"manifest:{n.name}:subject_NOT", f"a {kind[:-1]} names itself ciris-server, {kind}<triple>",
                          [n], PATTERNS, manifest=m)
            raise MeshError(f"{n.name}: the manifest names {m.get('project')} / {m.get('target')}")
        if m.get("state") not in STATES:
            ctx.step.fail(f"manifest:{n.name}:state_NOT", "the state is one of the five words", [n], PATTERNS, manifest=m)
            raise MeshError(f"{n.name}: state {m.get('state')!r}")
        # Nothing is registered under the harness genesis: no pass may be claimed.
        if m.get("state") == "verified" or data.get("registry_ok") or data.get("file_integrity_ok"):
            ctx.step.fail(f"manifest:{n.name}:claims_NOT", "with no pipeline granted, the node claims no pass",
                          [n], PATTERNS, manifest=m, registry_ok=data.get("registry_ok"),
                          file_integrity_ok=data.get("file_integrity_ok"))
            raise MeshError(f"{n.name}: a pass was claimed with nothing registered")
        # This device may ask again, and sees what an anonymous reader does not.
        st, body = n.api("POST", "/v1/system/verify-status/manifest", token=None)
        again = ((body or {}).get("data") or {}).get("manifest") or {}
        ctx.step(f"manifest:{n.name}:again", proves="this device asks for a fresh check and gets it",
                 status=st, state=again.get("state"), detail=again.get("detail"))
        if st not in (200, 202) or again.get("state") != m.get("state"):
            ctx.step.fail(f"manifest:{n.name}:again_NOT", "a fresh check from this device answers the same state",
                          [n], PATTERNS, status=st, body=str(body)[:300])
            raise MeshError(f"{n.name}: recheck answered {st}")
        if n.fold and "ciris_server" not in str(again.get("detail") or ""):
            ctx.step.fail(f"manifest:{n.name}:tree_NOT", "the wheel's node finds its library inside ciris_server/",
                          [n], PATTERNS, detail=again.get("detail"))
            raise MeshError(f"{n.name}: the installed tree was not found")
        lines = wait_for(f"{n.name}'s log line for a finished check",
                         lambda n=n: n.grep(r"self manifest: a check of this node's own files ended"), 30)
        ctx.step(f"manifest:{n.name}:logged", proves="each finished check leaves a line in the node's log",
                 lines=len(lines))


STAGES = {"self_manifest": stage_self_manifest}
SCENARIOS: Dict[str, Tuple[str, List[str]]] = {
    "self_manifest": ("fold-codes-only", ["boot", "self_manifest"]),
}
PLANS = {
    "self_manifest": "a node started from the installed wheel and one from the binary each check their own files after "
                     "their start, name their target, claim no pass with nothing registered, and check again when "
                     "this device asks",
}
