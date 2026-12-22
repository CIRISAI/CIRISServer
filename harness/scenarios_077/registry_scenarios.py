"""A build registered on any node is held by every serve node, row and blob
(CIRISServer#1074), on live links, with no restart and no hand signing.

Three serve nodes and one ordinary node (`registry_three_serve.json`). The
harness's canonicals are not seats of its test trust root, so this module
seats them, as the real ceremony seated registry-us and registry-eu:

1. `registry_root` (before boot): a THROWAWAY trust root by `genesis-ceremony
   dry-run --rehearsal-keys`; every node boots on it (CIRIS_TEST_GENESIS_BUNDLE).
2. `registry_seat`: each serve node answers `POST /v1/ceremony/pipeline/
   seat-drafts` (its own signed record and seat binding); `genesis-ceremony
   amend --add-seat` makes the successor that seats all three, holders A1 and
   B1 sign it with their rehearsal seeds, and every node imports it. Each
   node must then read all three as serve nodes of the trust root it holds.
3. `registry_grant`: the pipeline grant ceremony on serve-1 (the pipeline's
   record and binding, A1's grant drafted from the agreed plan, B1's voice,
   the owner's acceptance; `grant-status` read after each).
4. `registry_on_serve`: `ciris-build-sign register-edition2 --tree` against
   serve-1; serve-2 and serve-3 must answer the row `stands: true,
   blob_held: true` on `GET /v1/builds/{project}/{version}?target=`.
5. `registry_on_ordinary`: the same against alice's node (a new version);
   all three serve nodes must answer it.
6. `registry_waiting_zero`: every serve node's `builds_waiting_for_blob`
   (`GET /v1/federation/metrics`, `data.host.builds`) is 0.

  CIRIS_HARNESS_CEREMONY_TOOL   the genesis-ceremony binary
  CIRIS_BUILD_SIGN_BIN          the ciris-build-sign binary (CIRISVerify's build tool)

No node restarts after the boot. A file-tree row is used because the tool
writes its blob from a directory; a build-manifest row moves the same way
(both are listed by Persist's `build_blobs_missing`).
"""
from __future__ import annotations

import json
import os
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ciris_harness.server.mesh import MeshError, Node
from ciris_harness.server.scenarios import Ctx

PROJECT = "ciris-harness-registry"
TARGET = "python-source-tree"
CER = "/v1/ceremony/pipeline"
HELD_WITHIN_S = 480.0  # one slow beat (5 min: the node reads that it is seated) plus pulls
SEATED_WITHIN_S = 120.0
ROWS_WITHIN_S = 120.0
PATTERNS = r"registry blobs|builds:|blob|receipt|ceremony|trust root|seat"
TOPOLOGY = str(Path(__file__).resolve().parent / "registry_three_serve.json")


def _bin(env: str) -> str:
    p = os.environ.get(env, "")
    if not Path(p).is_file():
        raise MeshError(f"set {env} to the binary")
    return p


def _run(env: str, *args: str, timeout: int = 180, check: bool = True) -> subprocess.CompletedProcess:
    got = subprocess.run([_bin(env), *args], capture_output=True, text=True, timeout=timeout)
    if check and got.returncode != 0:
        raise MeshError(f"{Path(_bin(env)).name} {args[0]} exited {got.returncode}: {got.stderr[-800:]}")
    return got


def _ceremony(*args: str) -> str:
    return _run("CIRIS_HARNESS_CEREMONY_TOOL", *args).stdout


def _serve(ctx: Ctx) -> List[Node]:
    return list(ctx.mesh.canonicals)


def _ordinary(ctx: Ctx) -> Node:
    people = list(ctx.mesh.people)
    if not people:
        raise MeshError("this scenario needs an ordinary node beside the serve nodes")
    return people[0]


# ── 1. the throwaway trust root ──────────────────────────────────────────────


def stage_root(ctx: Ctx) -> None:
    out = Path(ctx.mesh.work) / "root"
    _ceremony("dry-run", "--out", str(out), "--rehearsal-keys", "--seat", "canonical-1=127.0.0.1:9")
    pkg = out / "package"
    terms = json.loads((pkg / "terms.json").read_text())
    body = {"statements": [p.read_bytes().hex() for p in sorted(pkg.glob("*.cose"))],
            "attestation_root": next(out.glob("*.der")).read_bytes().hex(), "object_id": terms["bundle_object_id"]}
    (out / "v1.json").write_text(json.dumps(body))
    os.environ["CIRIS_TESTING_MODE"] = "true"
    os.environ["CIRIS_TEST_GENESIS_BUNDLE"] = str(out / "v1.json")
    ctx.values["registry_root"] = out
    ctx.values["registry_keys"] = out / "rehearsal-keys"
    ctx.step("registry:mint", proves="a throwaway trust root whose holders can sign here", root=terms["bundle_object_id"][:12])


# ── 2. seat the three serve nodes ────────────────────────────────────────────


def _seats_held(n: Node) -> List[str]:
    """The serve nodes of the head this node holds (`GET /v1/trust-root/lineage-head`)."""
    st, h = n.api("GET", "/v1/trust-root/lineage-head", token=None)
    if st != 200 or not isinstance(h, dict):
        return []
    head = h.get("head")
    for x in h.get("heads") or []:
        if x.get("object_id") == head:
            return [str(s) for s in x.get("serve_nodes") or []]
    return []


def stage_seat(ctx: Ctx) -> None:
    root: Path = ctx.values["registry_root"]
    keys: Path = ctx.values["registry_keys"]
    der = str(next(root.glob("*.der")))
    work = Path(ctx.mesh.work) / "seat"
    work.mkdir(exist_ok=True)
    drafts: List[Path] = []
    for n in _serve(ctx):
        ans = n.must("POST", f"{CER}/seat-drafts",
                     {"dial_hints": [{"kind": "tcp", "host": "127.0.0.1", "port": n.port}]}, token=None)
        f = work / f"{n.name}.seat.json"
        f.write_text(json.dumps(ans))
        drafts.append(f)
        ctx.step(f"registry:seat_drafts:{n.name}", proves="the serve node signs its own seat rows", node=n.identity().get("node_key_id"))
    amend = work / "amend"
    args = ["amend", "--predecessor", str(root / "package"), "--out", str(amend), "--root", der]
    for f in drafts:
        args += ["--add-seat", str(f)]
    _ceremony(*args)
    for holder in ("A1", "B1"):
        _ceremony("sign-amend", "--predecessor", str(root / "package"), "--amend", str(amend), "--root", der, "--yes",
                  "--ed25519-seed", str(keys / f"{holder}.ed25519.seed"), "--mldsa-secret", str(keys / f"{holder}.mldsa65.seed"))
    body_file = work / "import.json"
    _ceremony("check-amend", "--predecessor", str(root / "package"), "--amend", str(amend), "--root", der,
              "--import-out", str(body_file))
    body = json.loads(body_file.read_text())
    for n in ctx.mesh.nodes.values():
        st, got = n.api("POST", "/v1/trust-root/import", body, token=None)
        ctx.step(f"registry:import:{n.name}", status=st, body=str(got)[:200])
        if st != 200:
            raise MeshError(f"{n.name} did not take the successor that seats the serve nodes: {st} {str(got)[:300]}")
    want = {n.identity().get("node_key_id") or n.node_key_id for n in _serve(ctx)}
    for n in ctx.mesh.nodes.values():
        end = time.monotonic() + SEATED_WITHIN_S
        held: List[str] = []
        while time.monotonic() < end:
            held = _seats_held(n)
            if want <= set(held):
                break
            time.sleep(2)
        ctx.step(f"registry:seated:{n.name}", proves="the node reads all three serve nodes as seats of its trust root",
                 seats=len(held), all_three=want <= set(held))
        if not want <= set(held):
            ctx.step.fail(f"registry:seated_NOT:{n.name}", "the three serve nodes are not seats of the trust root this "
                          "node holds: no pull would start", [n], PATTERNS, held=held[:6])


# ── 3. the pipeline grant ────────────────────────────────────────────────────


def _pub(ctx: Ctx, who: str) -> Dict[str, str]:
    return json.loads((ctx.values["registry_keys"] / f"{who}.public.json").read_text())


def _sign(ctx: Ctx, who: str, draft: Any, name: str) -> Path:
    d = Path(ctx.mesh.work) / "rows"
    d.mkdir(exist_ok=True)
    (d / f"{name}.draft.json").write_text(json.dumps(draft))
    k = ctx.values["registry_keys"]
    _ceremony("sign-draft", "--draft", str(d / f"{name}.draft.json"), "--out", str(d / f"{name}.statement"), "--yes",
              "--ed25519-seed", str(k / f"{who}.ed25519.seed"), "--mldsa-secret", str(k / f"{who}.mldsa65.seed"))
    return d / f"{name}.statement"


def _keep(ctx: Ctx, n: Node, f: Path, door: str) -> Optional[str]:
    got = n.must("POST", f"{CER}/statements", {"statements": [f.read_text().strip()], "door": door}, token=None)["results"][0]
    ctx.step(f"registry:keep:{f.stem}", on=n.name, row=(got.get("row") or "")[:12], outcome=got.get("outcome"), refused=got.get("refused"))
    if got.get("refused"):
        raise MeshError(f"{n.name} refused {f.stem}: {got['refused']}")
    return got.get("row")


def _grant_status(ctx: Ctx, n: Node, row: str, label: str) -> Optional[str]:
    code, st = n.api("POST", f"{CER}/grant-status", {"grant_row": row}, token=None)
    st = st if isinstance(st, dict) else {}
    ctx.step(f"registry:grant_status:{label}", on=n.name, status=code, state=st.get("state"), held=st.get("voices_held"),
             needed=st.get("voices_needed"), scope=st.get("scope"), projects=st.get("projects"), reason=st.get("reason_id"))
    if code != 200:
        # Recorded, not fatal: the later stages say whether the grant stands.
        ctx.step.fail(f"registry:grant_status_NOT:{label}", "the node could not read the grant's state", [n], PATTERNS,
                      status=code, body=str(st)[:300])
        return None
    return st.get("state")


def stage_grant(ctx: Ctx) -> None:
    """The pipeline-grant steps in the order of the real sitting (0.7.7): the
    grant is drafted from the AGREED PLAN (CIRISServer#1051: the route
    refuses a request without one, or anything the plan does not say), and
    `grant-status` is read after each voice, as the runbook does."""
    n = _serve(ctx)[0]
    owner, pipe, a1, b1 = (_pub(ctx, w) for w in ("owner", "pipeline", "A1", "B1"))
    # The plan agreed before the sitting: the pipeline, its one project, the
    # scope (bare `infra:attest`, as the grants of 2026-12-20; a sub-scope
    # such as `infra:attest:provenance:file_manifest` is also a pipeline
    # scope), and the node that keeps the rows. The bundle is left out: the
    # node names the bundle in force in its answer, and the plan's digest is
    # what the holders compare.
    plan = {"name": "registry-harness", "scope": "infra:attest", "keeper": n.identity().get("node_key_id") or n.node_key_id,
            "pipelines": [{"pipeline": pipe["identity_ref"], "project": PROJECT}]}

    def draft(what: str, body: Dict[str, Any]) -> Any:
        return n.must("POST", f"{CER}/{what}-draft", body, token=None)["draft"]

    for who, k, kind in (("owner", owner, "user"), ("pipeline", pipe, "node")):
        f = _sign(ctx, who, draft("key-record", {"ed25519_pub_hex": k["ed25519_pub_hex"], "mldsa65_pub_hex": k["mldsa65_pub_hex"],
                                                 "identity_type": kind}), f"{who}-record")
        _keep(ctx, n, f, "put")
    binding = _sign(ctx, "owner", draft("binding", {"pipeline": pipe["identity_ref"], "owner": owner["identity_ref"]}), "binding")
    _keep(ctx, n, binding, "owner_binding")
    _keep(ctx, n, _sign(ctx, "pipeline", draft("voice", {"statement": binding.read_text().strip(), "voicer": pipe["identity_ref"]}), "voice"), "voice")
    answer = n.must("POST", f"{CER}/grant-draft", {"plan": plan, "pipeline": pipe["identity_ref"], "project": PROJECT,
                                                   "holder": a1["identity_ref"]}, token=None)
    off = [r for r in answer.get("plan_check") or [] if not r.get("same")]
    ctx.step("registry:grant_draft", on=n.name, plan_digest=(answer.get("plan_digest") or "")[:16],
             bundle=(answer.get("bundle") or "")[:12], off_plan=off, proves="the grant is drafted from the agreed plan")
    if off or not answer.get("plan_check"):
        raise MeshError(f"the grant draft does not say what the plan says: {answer.get('plan_check')}")
    grant = _sign(ctx, "A1", answer["draft"], "grant")
    row = _keep(ctx, n, grant, "put")
    if _grant_status(ctx, n, row, "one_voice") not in (None, "short"):
        ctx.step.fail("registry:grant_short_NOT", "one holder's voice should leave the grant short of its count", [n], PATTERNS)
    second = _sign(ctx, "B1", draft("voice", {"statement": grant.read_text().strip(), "voicer": b1["identity_ref"]}), "grantvoice")
    _keep(ctx, n, second, "put")
    if _grant_status(ctx, n, row, "two_voices") not in (None, "awaiting_acceptance"):
        ctx.step.fail("registry:grant_awaits_NOT", "with the count met the grant should wait for the owner's acceptance", [n], PATTERNS)
    acc = _sign(ctx, "owner", draft("acceptance", {"owner": owner["identity_ref"], "grant_row": row}), "acceptance")
    _keep(ctx, n, acc, "voice")
    if _grant_status(ctx, n, row, "accepted") not in (None, "granted"):
        ctx.step.fail("registry:granted_NOT", "the accepted grant does not confer", [n], PATTERNS)
    ctx.step("registry:granted", proves="the pipeline holds a two-holder grant for the project, accepted by its owner",
             on=n.name, grant=(row or "")[:12])


# ── 4, 5. register, and every serve node holds it ────────────────────────────


def _tree(ctx: Ctx, version: str) -> Path:
    d = Path(ctx.mesh.work) / "trees" / version
    (d / "pkg").mkdir(parents=True, exist_ok=True)
    (d / "pkg" / "__init__.py").write_text(f"VERSION = {version!r}\n")
    (d / "pkg" / "main.py").write_text("def main():\n    return 0\n")
    return d


def _register(ctx: Ctx, on: Node, version: str) -> None:
    keys = ctx.values["registry_keys"]
    got = _run("CIRIS_BUILD_SIGN_BIN", "register-edition2", "--server", on.url, "--project", PROJECT, "--version", version,
               "--target", TARGET, "--tree", str(_tree(ctx, version)),
               "--ed25519-seed", str(keys / "pipeline.ed25519.seed"), "--mldsa-secret", str(keys / "pipeline.mldsa65.seed"),
               "--wait-secs", str(int(ROWS_WITHIN_S)), "--poll-secs", "2", timeout=int(ROWS_WITHIN_S) + 60, check=False)
    ctx.step(f"registry:register:{on.name}:{version}", proves="the pipeline's tool registers the tree row and puts its blob",
             exit=got.returncode, tail=(got.stderr or got.stdout)[-400:])
    if got.returncode != 0:
        ctx.step.fail(f"registry:register_NOT:{on.name}:{version}", "the tool did not register the build on the node it "
                      "was given (the rest of this stage then proves nothing)", [on], PATTERNS)


def _tree_row(n: Node, version: str) -> Dict[str, Any]:
    st, b = n.api("GET", f"/v1/builds/{PROJECT}/{version}?target={TARGET}", token=None)
    rows = (b or {}).get("rows") or [] if isinstance(b, dict) else []
    mine = [r for r in rows if r.get("kind") == "file_manifest"]
    return {"status": st, **(mine[0] if mine else {"listed": False})}


def _held_everywhere(ctx: Ctx, version: str, nodes: List[Node], label: str) -> None:
    seen: Dict[str, Dict[str, Any]] = {}
    t0 = time.monotonic()
    while time.monotonic() - t0 < HELD_WITHIN_S:
        for n in nodes:
            if seen.get(n.name, {}).get("ok"):
                continue
            r = _tree_row(n, version)
            ok = r.get("stands") is True and r.get("blob_held") is True
            seen[n.name] = {"ok": ok, "secs": round(time.monotonic() - t0, 1), "stands": r.get("stands"),
                            "blob_held": r.get("blob_held"), "lacks": r.get("lacks"), "refusal": r.get("refusal")}
        if all(v["ok"] for v in seen.values()) and len(seen) == len(nodes):
            break
        time.sleep(3)
    for n in nodes:
        s = seen.get(n.name, {})
        ctx.step(f"registry:{label}:{n.name}", proves="the serve node holds the row and its blob, and the row stands", **s)
        if not s.get("ok"):
            ctx.step.fail(f"registry:{label}_NOT:{n.name}", f"not `stands: true, blob_held: true` after {HELD_WITHIN_S:.0f} s "
                          "on live links (a row with `lacks: [blob]` is the #1074 gap)", [n], PATTERNS, **s)


def stage_on_serve(ctx: Ctx) -> None:
    first, *others = _serve(ctx)
    version = f"0.0.{int(time.time()) % 100000}"
    _register(ctx, first, version)
    _held_everywhere(ctx, version, others, "held_from_serve")


def stage_on_ordinary(ctx: Ctx) -> None:
    a = _ordinary(ctx)
    version = f"0.1.{int(time.time()) % 100000}"
    _register(ctx, a, version)
    _held_everywhere(ctx, version, _serve(ctx), "held_from_ordinary")


def _waiting(n: Node) -> Tuple[int, Any]:
    st, b = n.api("GET", "/v1/federation/metrics", token=None)
    builds = (((b or {}).get("data") or {}).get("host") or {}).get("builds") if isinstance(b, dict) else None
    return st, builds


def stage_waiting_zero(ctx: Ctx) -> None:
    for n in _serve(ctx):
        st, builds = _waiting(n)
        w = (builds or {}).get("builds_waiting_for_blob")
        ctx.step(f"registry:waiting:{n.name}", proves="the serve node says it lacks no build blob", status=st, builds=builds)
        if w != 0:
            ctx.step.fail(f"registry:waiting_NOT:{n.name}", "a serve node still counts builds waiting for a blob", [n],
                          PATTERNS, builds=builds)


STAGES = {
    "registry_root": stage_root,
    "registry_seat": stage_seat,
    "registry_grant": stage_grant,
    "registry_on_serve": stage_on_serve,
    "registry_on_ordinary": stage_on_ordinary,
    "registry_waiting_zero": stage_waiting_zero,
}
SCENARIOS: Dict[str, Tuple[str, List[str]]] = {
    "registry_all_serve": (TOPOLOGY, ["registry_root", "boot", "claim", "registry_seat", "registry_grant",
                                      "registry_on_serve", "registry_on_ordinary", "registry_waiting_zero"]),
}
PLANS = {
    "registry_root": "mint a throwaway trust root with rehearsal keys; every node boots on it",
    "registry_seat": "a successor seats the three serve nodes; every node imports it and reads them as seats",
    "registry_grant": "a two-holder pipeline grant, accepted by its owner, kept on serve-1",
    "registry_on_serve": "a tree registered on serve-1 stands with its blob on serve-2 and serve-3",
    "registry_on_ordinary": "a tree registered on the ordinary node stands with its blob on all three serve nodes",
    "registry_waiting_zero": "every serve node counts no build waiting for a blob",
}
