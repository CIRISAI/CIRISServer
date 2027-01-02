#!/usr/bin/env python3
"""The test programs CI runs, as `--test NAME ...`, read from ci.yml itself.

scripts/preflight.sh had a list of its own, and it was half as long as CI's. Stdlib only.
"""

import pathlib
import re
import sys

CI = pathlib.Path(__file__).resolve().parent.parent / ".github/workflows/ci.yml"
STEP = "      - name: test (the library's unit tests and the named suites)\n"


def suites(text: str) -> list[str]:
    _, found, rest = text.partition(STEP)
    if not found:
        raise SystemExit("ci.yml has no step that runs the named suites")
    step = re.split(r"\n {6}(?:- |#)", rest, maxsplit=1)[0]
    names = re.findall(r"--test ([A-Za-z0-9_]+)", step)
    if not names:
        raise SystemExit("the step that runs the named suites names none")
    return names


if __name__ == "__main__":
    print(" ".join(f"--test {n}" for n in suites(CI.read_text(encoding="utf-8"))))
    sys.exit(0)
