"""The CSD/4 catalogue model (FSD/CSD4.md), no binary.

    python3 -m harness.csd4 evaluate [--json]          # is the catalogue sound?
    python3 -m harness.csd4 plan [--csd CSD-091,...]   # which entries, which checkpoints
    python3 -m harness.csd4 trace                      # every entry's states, step by step (release asset)

The catalogue's builder drove 0.5's routes and is not on the 0.6 line; 0.6's
own harness is `ciris-harness server`, in CIRISHarness (FSD/SERVER_0_6_HARNESS.md).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import model


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("verb", choices=["evaluate", "plan", "trace"])
    ap.add_argument("--csd", default="", help="plan: comma-separated CSD ids (default: every requirement)")
    ap.add_argument("--requirements", type=Path, default=None)
    ap.add_argument("--json", action="store_true", help="evaluate: JSON instead of the table")
    ap.add_argument("--include-known-red", action="store_true",
                    help="plan: count steps marked known_red as buildable")
    args = ap.parse_args()
    model.INCLUDE_KNOWN_RED = args.include_known_red
    if args.verb == "trace":
        print(json.dumps(model.traces(), indent=1, sort_keys=True))
        return 0
    reqs = model.load_requirements(args.requirements or model.REQUIREMENTS)
    if args.verb == "evaluate":
        rep = model.evaluate(reqs=reqs)
        print(json.dumps(rep, indent=1, default=str) if args.json else model.summary(rep))
        return 0 if rep["ok"] else 1
    want = {c.strip() for c in args.csd.split(",") if c.strip()}
    if want:
        unknown = want - {r.csd for r in reqs}
        if unknown:
            raise SystemExit(f"no requirements for {sorted(unknown)} in {model.REQUIREMENTS}")
        reqs = [r for r in reqs if r.csd in want]
    print(json.dumps(model.plan(reqs, model.catalogue()).as_dict(), indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
