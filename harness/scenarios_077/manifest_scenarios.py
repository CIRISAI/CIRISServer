"""A node reports its own files against its build's record (CIRISServer#1091).

`GET /v1/system/verify-status` carries a `manifest` object: the project, the
version, the target this build names itself by, one word for the app
(`verified`, `mismatch`, `not_registered`, `waiting`, `not_checkable`), the
tokens of the record's standing and its approval as Persist returns them, and
Verify's file counts once the record stands and is approved (Verify 26's
`check_file_tree`).
This scenario boots one node from an INSTALLED WHEEL (the `fold` node, as
agent 3.0 boots it) and one from the binary, and reads what each says:

- `self_manifest`: each node's first check ends without being asked; the
  wheel names a `wheel-` target, asks a seat about the shipped pipeline hint
  and, with no record held (the harness genesis grants no pipeline), answers
  `not_registered` (a seat answered) or `waiting` / `nobody_asked_yet` (no
  seat could be asked); the binary names a `binary-`
  target and answers `not_checkable` / `self_manifest.standalone_binary`
  (left out of 0.7.7); neither claims a pass; `binary_ok` is false with
  `binary_self_check: unavailable:not_run`, `registry_ok` keeps its meaning
  and there is no `file_integrity_ok`; `?refresh=true` answers at once and a
  check runs; each finished check leaves a line in the node's log.

What the harness lacks to show a record that stands: its nodes boot on the
release's baked genesis, whose holders are real people, so no pipeline grant
for `ciris-server` can be minted in a run and no tree can be registered for
the wheel under test. `tests/self_manifest.rs` covers that on persist's test
genesis. A harness that could boot a node on a test genesis from an installed
(or `test-anchor`) wheel could register the wheel's own record with
`tools/release/register_builds.py` and read `files_match_with_caches` (an
installed wheel has Python caches), then `mismatch` after changing one byte.
"""
from __future__ import annotations

from typing import Any, Dict, List, Tuple

from ciris_harness.server.mesh import MeshError, Node, wait_for
from ciris_harness.server.scenarios import Ctx

PATTERNS = r"self manifest|verify-status|ERROR|WARN"
# The first check waits 30 s after the start (src/self_manifest.rs FIRST_DELAY).
FIRST_CHECK_WITHIN_S = 120.0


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
        # The wheel asks a seat about the shipped pipeline hint: a seat that
        # answers holds no record here (not_registered); a mesh with no seat it
        # can reach is a wait (nobody_asked_yet). The binary is left out.
        wants = ([("not_registered", "self_manifest.not_registered"), ("waiting", "self_manifest.nobody_asked_yet")]
                 if n.fold else [("not_checkable", "self_manifest.standalone_binary")])
        ctx.step(f"manifest:{n.name}", proves="the node checked its own files once after its start, without being asked",
                 state=m.get("state"), reason_id=m.get("reason_id"), target=m.get("target"),
                 standing=m.get("standing"), approval=m.get("approval"))
        if m.get("project") != "ciris-server" or not str(m.get("target", "")).startswith(kind):
            ctx.step.fail(f"manifest:{n.name}:subject_NOT", f"a {kind[:-1]} names itself ciris-server, {kind}<triple>",
                          [n], PATTERNS, manifest=m)
            raise MeshError(f"{n.name}: the manifest names {m.get('project')} / {m.get('target')}")
        if (m.get("state"), m.get("reason_id")) not in wants:
            ctx.step.fail(f"manifest:{n.name}:state_NOT", f"with nothing registered this node answers one of {wants}",
                          [n], PATTERNS, manifest=m)
            raise MeshError(f"{n.name}: {m.get('state')} / {m.get('reason_id')}")
        claims = (data.get("binary_ok"), data.get("binary_self_check"), "file_integrity_ok" in data)
        if claims != (False, "unavailable:not_run", False) or not data.get("verify_version"):
            ctx.step.fail(f"manifest:{n.name}:claims_NOT", "no self-check is claimed and the file check lives in manifest only",
                          [n], PATTERNS, binary_ok=claims[0], binary_self_check=claims[1], verify_version=data.get("verify_version"))
            raise MeshError(f"{n.name}: verify-status claims {claims}")
        # `?refresh=true` answers at once with the last result, and a check runs.
        before = m.get("checked_at")
        st, body = n.api("GET", "/v1/system/verify-status?refresh=true", token=None)
        ctx.step(f"manifest:{n.name}:refresh", proves="a refresh answers at once", status=st)
        if st != 200:
            ctx.step.fail(f"manifest:{n.name}:refresh_NOT", "verify-status answers at once, always", [n], PATTERNS, status=st)
            raise MeshError(f"{n.name}: verify-status?refresh=true answered {st}")
        # At most one check starts a minute: ask again until one has run.
        def refreshed(n: Node = n) -> bool:
            n.api("GET", "/v1/system/verify-status?refresh=true", token=None)
            return (_checked(n).get("checked_at") or before) != before

        wait_for(f"{n.name}'s refreshed check", refreshed, 150, every=10.0)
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
                     "their start, name their target, claim no pass with nothing registered, and check again on "
                     "?refresh=true",
}
