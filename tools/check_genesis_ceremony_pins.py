#!/usr/bin/env python3
"""The genesis-ceremony tool pins the server's own Persist and Verify tags.

On 2026-12-20 the tool pinned persist v63.2.0 beside a server on v63.2.1
(CIRISServer#1045): a ceremony tool that reads rows by another substrate's
rules can refuse, or sign, what the server would not. Run by ci.yml and by
scripts/preflight.sh, from the repository root. Stdlib only.
"""

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
REPOS = ("CIRISPersist", "CIRISVerify")


def tags(path: str, repo: str) -> set[str]:
    text = (ROOT / path).read_text(encoding="utf-8")
    # A tag, or a rev while a branch adopts an unreleased part: either way
    # the tool must name the same one as the server.
    return set(re.findall(rf'github\.com/CIRISAI/{repo}",\s*(?:tag|rev)\s*=\s*"([^"]+)"', text))


def main() -> int:
    bad = []
    for repo in REPOS:
        server = tags("Cargo.toml", repo)
        tool = tags("tools/genesis-ceremony/Cargo.toml", repo)
        if not tool or tool != server:
            bad.append(f"{repo}: server {sorted(server)}, genesis-ceremony {sorted(tool)}")
    if bad:
        print("::error::genesis-ceremony and the server pin different substrate tags: " + "; ".join(bad))
        return 1
    print("genesis-ceremony pins the server's tags")
    return 0


if __name__ == "__main__":
    sys.exit(main())
