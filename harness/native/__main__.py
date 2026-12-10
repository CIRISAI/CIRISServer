"""The 0.6 native harness (FSD/SERVER_0_6_HARNESS.md).

    python3 -m harness.native <scenario> --binary target/debug/ciris-server [--topology pair] [--keep]
    python3 -m harness.native roll --binary OLD --roll-to NEW [--topology pair]
    python3 -m harness.native topologies          # the built-in topologies
    python3 -m harness.native down --work DIR     # stop a --keep mesh
    python3 -m harness.native peer up|code|add|chat|accept|say|name|status|down --work DIR
                                                  # a FIELD PEER: one kept node on the LAN address
                                                  # that a phone or desktop app adds by contact code
                                                  # (peer.py; `peer --help`)

Scenarios: claim, contact, chat, room_file, call, traces, fold, all.

`--binary` is a production `ciris-server` (`cargo build --bin ciris-server`).
Every node is started with an explicit `--bootstrap`, so no node dials
anything outside this mesh. Ports come from 4600–4799. Node logs:
<work>/<node>/node.log; the run's record: <work>/report.json.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import traceback
from pathlib import Path

from . import scenarios as sc
from . import topology as topo
from .mesh import Mesh, MeshError


def _fold_python(args: argparse.Namespace) -> tuple[str, str]:
    """(python, why-not). The fold needs a Python whose `ciris_server` is the
    0.6 wheel: it has `serve_with_python_adapter` and no `edge` module."""
    import subprocess
    py = args.fold_python or os.environ.get("HARNESS_FOLD_PYTHON", "")
    if not py:
        return "", ("no 0.6 wheel to fold: pass --fold-python (or HARNESS_FOLD_PYTHON) naming a Python "
                    "whose ciris_server is the 0.6 wheel")
    probe = ("import ciris_server as c, sys; "
             "sys.exit(0 if hasattr(c, 'serve_with_python_adapter') and not hasattr(c, 'edge') else 3)")
    got = subprocess.run([py, "-I", "-c", probe], capture_output=True, text=True)
    if got.returncode != 0:
        return "", f"{py}: ciris_server there is not the 0.6 wheel ({(got.stderr or 'has .edge: a 0.5 wheel').strip()[-300:]})"
    return py, ""


def main() -> int:
    if len(sys.argv) > 1 and sys.argv[1] == "peer":
        # A field peer: one kept node a real device can add (peer.py).
        from .peer import main as peer_main
        return peer_main(sys.argv[2:])
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("verb", choices=sorted(sc.SCENARIOS) + ["roll", "topologies", "down"])
    ap.add_argument("--binary", type=Path, help="the ciris-server to run (roll: the OLD one)")
    ap.add_argument("--roll-to", type=Path, help="roll: the NEW ciris-server")
    ap.add_argument("--topology", default="", help="a built-in name or a .json/.yaml file (default: the scenario's)")
    ap.add_argument("--work", type=Path, default=None)
    ap.add_argument("--keep", action="store_true", help="leave the nodes running")
    ap.add_argument("--include-known-red", action="store_true",
                    help="run the steps marked known_red (a filed defect) to see whether they are fixed")
    ap.add_argument("--ready-wait", type=float, default=240)
    ap.add_argument("--arrive-wait", type=float, default=180)
    ap.add_argument("--rust-log", default="info")
    ap.add_argument("--churn", type=int, default=150, help="seat_churn: throwaway claimed nodes the seat meets first")
    ap.add_argument("--churn-wave", type=int, default=6, help="seat_churn: throwaway nodes alive at once")
    ap.add_argument("--settle", type=int, default=120,
                    help="seat_peer_memory: seconds after the last throwaway node is gone before the seat's heap is read")
    ap.add_argument("--peer-heap-kb", type=float, default=64.0,
                    help="seat_peer_memory: budget for heap the seat still holds per peer that has gone (KiB)")
    ap.add_argument("--seat-env", action="append", default=[], metavar="K=V",
                    help="an environment setting for the canonical(s) (repeatable)")
    ap.add_argument("--seat-idle-cpu", type=float, default=0.5,
                    help="seat_churn: the seat's CPU budget (cores) a minute after the pair left")
    ap.add_argument("--seat-ids-per-row", type=float, default=0.0,
                    help="seat_churn: budget for ids advertised per row served while the pair is up (0: report only)")
    ap.add_argument("--fold-python", default="", help="fold: a Python with the 0.6 ciris_server wheel")
    ap.add_argument("--agent-dir", default=os.environ.get("HARNESS_AGENT_DIR", ""),
                    help="fold: a CIRISAgent checkout; its BrainAdapter is the fold's adapter")
    ap.add_argument("--no-call", action="store_true", help="roll: check chat only after each replacement")
    args = ap.parse_args()
    sc.INCLUDE_KNOWN_RED = args.include_known_red

    if args.verb == "topologies":
        print(json.dumps(topo.BUILTIN, indent=1))
        return 0
    work = args.work or Path(os.environ.get("TMPDIR", "/tmp")) / f"ciris06-harness-{args.verb}"
    if args.verb == "down":
        print(json.dumps({"stopped": Mesh.down(work)}))
        return 0
    if args.binary is None:
        ap.error(f"--binary is required for {args.verb}")
    if args.verb == "roll" and args.roll_to is None:
        ap.error("roll needs --roll-to NEW")

    default_topo, stages = sc.SCENARIOS.get(args.verb, ("pair", []))
    try:
        t = topo.load(args.topology or default_topo)
    except topo.Unrealizable as e:
        print(json.dumps({"verdict": "UNREALIZABLE", "error": str(e)}))
        return 2

    fold_py = ""
    if any(n.get("fold") for n in t["nodes"]):
        fold_py, why = _fold_python(args)
        if not fold_py:
            result = {"verdict": "SKIPPED", "why": why}
            print("═══ VERDICT", json.dumps(result, indent=1))
            return 0
        if args.agent_dir:
            os.environ["HARNESS_AGENT_DIR"] = args.agent_dir

    mesh = Mesh(args.binary, work, keep=args.keep, rust_log=args.rust_log, fold_python=fold_py)
    code = 0
    with mesh:
        try:
            if args.verb == "roll":
                from .roll import roll
                result = roll(mesh, args, t)
            else:
                result = sc.run_stages(mesh, args, t, stages)
        except MeshError as e:
            result = {"verdict": "BROKEN", "error": str(e)[:2000]}
        except Exception:  # noqa: BLE001
            result = {"verdict": "CRASH", "error": traceback.format_exc()[-2000:]}
        code = {"PASS": 0, "SKIPPED": 0, "FAIL": 1, "BROKEN": 2}.get(result.get("verdict"), 3)
        summary = {k: v for k, v in result.items() if k not in ("steps", "values")}
        print("═══ VERDICT", json.dumps(summary, indent=1, default=str))
        report = {"verb": args.verb, "topology": t, "binary": str(mesh.binary),
                  "roll_to": str(args.roll_to) if args.roll_to else None,
                  "include_known_red": args.include_known_red, **result, "nodes": mesh.state()}
        (mesh.work / "report.json").write_text(json.dumps(report, indent=1, default=str), encoding="utf-8")
        print(f"report: {mesh.work / 'report.json'}")
        if args.keep:
            print(f"nodes left running — `python3 -m harness.native down --work {mesh.work}` stops them")
            mesh.write_tokens()
            print(json.dumps(mesh.state(), indent=1))
    return code


if __name__ == "__main__":
    sys.exit(main())
