#!/usr/bin/env python3
"""Write the manifest of each adapter this node is built with.

An adapter is a folder `src/units/{id}/`. Its manifest names each of its files
with the SHA-256 of its bytes, and the digest of the manifest names the adapter
in every row the node signs for what a service answered it (CC 2.7.11,
CC 3.1.9.4). The bytes are those of `ciris_units::manifest`: a map in
deterministic CBOR, `{path: [-16, sha256]}`. The manifest ships in the wheel, so
the signed file list of a release names it too.

    python3 tools/gen_units.py            # write python/ciris_server/units/*.cbor
    python3 tools/gen_units.py --check    # fail where one is stale

Run it after every change in such a folder, and commit what it writes. Every
file in the folder counts, so an adapter's tests stand outside it.
"""

import hashlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
UNITS = ROOT / "src" / "units"
WRITTEN = ROOT / "python" / "ciris_server" / "units"


def head(major: int, n: int) -> bytes:
    """The first bytes of a CBOR item: its major type and its length."""
    if n < 24:
        return bytes([major << 5 | n])
    if n < 256:
        return bytes([major << 5 | 24, n])
    return bytes([major << 5 | 25]) + n.to_bytes(2, "big")


def manifest(folder: Path) -> bytes:
    members = {}
    for path in folder.rglob("*"):
        if path.is_file():
            name = path.relative_to(folder).as_posix().encode()
            digest = hashlib.sha256(path.read_bytes()).digest()
            members[head(3, len(name)) + name] = head(4, 2) + head(1, 15) + head(2, len(digest)) + digest
    # Deterministic: by the encoded keys.
    return head(5, len(members)) + b"".join(k + v for k, v in sorted(members.items()))


def main() -> int:
    check = sys.argv[1:] == ["--check"]
    if sys.argv[1:] and not check:
        print(__doc__, file=sys.stderr)
        return 2
    want = {WRITTEN / f"{f.name}.cbor": manifest(f) for f in sorted(UNITS.iterdir()) if f.is_dir()}
    stale = [p for p, b in want.items() if not p.exists() or p.read_bytes() != b]
    gone = [p for p in WRITTEN.glob("*.cbor") if p not in want]
    if check:
        for p in stale + gone:
            print(f"stale: {p.relative_to(ROOT)}", file=sys.stderr)
        if stale or gone:
            print("run `python3 tools/gen_units.py` and commit what it writes", file=sys.stderr)
        return 1 if stale or gone else 0
    WRITTEN.mkdir(exist_ok=True)
    for p in gone:
        p.unlink()
    for p in stale:
        p.write_bytes(want[p])
    for p, b in want.items():
        print(f"{p.relative_to(ROOT)}  {hashlib.sha256(b).hexdigest()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
