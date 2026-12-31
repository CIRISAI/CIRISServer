"""Sign CIRIS.app: every program and library in it, then the app itself.

    python3 -I installers/desktop/macos/sign_app.py CIRIS.app --identity NAME_OR_HASH

`codesign --deep` isn't enough. It finds no code under Contents/Resources, where the
payload is, and none inside a JAR, and Apple's notary refuses an app over either. So
this looks at every file's first bytes, opens the JARs, signs what it finds from the
inside out, and puts the signed libraries back into their JARs.

The identity `-` signs ad hoc: no certificate, no timestamp, the same hardened
runtime. Pull requests do that, to try the rest without the certificate.

entitlements.plist is what the hardened runtime, which the notary asks for, leaves
allowed (no remarks in there: macOS has refused programs over one):
  allow-jit, allow-unsigned-executable-memory  Java compiles as it runs
  disable-library-validation  "Upgrade now" installs packages from PyPI, whose
                              libraries CIRIS L3C didn't sign
  audio-input, camera         calls; macOS still asks the person first
"""

from __future__ import annotations

import argparse
import hashlib
import os
import struct
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path

THIN = {b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe"}  # 64 and 32 bit, little-endian
FAT = b"\xca\xfe\xba\xbe"  # also a Java class, whose next four bytes are its version (45 and up)
MH_EXECUTE = 2
LC_BUILD_VERSION = 0x32
PER_CALL = 40


def is_code(head: bytes) -> bool:
    """Whether a file that starts with these 8 bytes is a Mach-O program or library."""
    return head[:4] in THIN or (head[:4] == FAT and 0 < struct.unpack(">I", head[4:8])[0] < 20)


def is_program(path: Path) -> bool:
    """A Mach-O that is started by itself, not loaded: it takes the entitlements."""
    with path.open("rb") as f:
        head = f.read(16)
    return head[:4] in THIN and struct.unpack("<I", head[12:16])[0] == MH_EXECUTE


def find(app: Path) -> tuple[list[Path], list[Path]]:
    """The app's Mach-O files, and its JARs that hold some."""
    code, jars = [], []
    for folder, _, names in os.walk(app):
        for name in sorted(names):
            path = Path(folder, name)
            if path.is_symlink():
                continue
            with path.open("rb") as f:
                head = f.read(8)
            if is_code(head):
                code.append(path)
            elif head[:4] == b"PK\x03\x04" and code_in(path):
                jars.append(path)
    return code, jars


def code_in(jar: Path) -> list[str]:
    found = []
    with zipfile.ZipFile(jar) as z:
        for info in z.infolist():
            with z.open(info) as f:
                if is_code(f.read(8)):
                    found.append(info.filename)
    return found


def state_sdk(path: Path) -> bool:
    """Give a library that names no SDK the version of macOS it is for.

    The notary refuses what was built with an SDK before 10.9, and "none" counts as
    that. FFmpeg's libatomic comes from GCC, which writes none.
    """
    data = bytearray(path.read_bytes())
    if data[:4] != b"\xcf\xfa\xed\xfe":
        return False
    at = 32
    for _ in range(struct.unpack_from("<I", data, 16)[0]):
        cmd, size = struct.unpack_from("<II", data, at)
        if cmd == LC_BUILD_VERSION:
            minos, sdk = struct.unpack_from("<II", data, at + 12)
            if sdk == 0:
                struct.pack_into("<I", data, at + 16, minos)
                path.write_bytes(data)
                return True
        at += size
    return False


def codesign(identity: str, paths: list[Path], entitlements: Path | None = None) -> None:
    argv = ["codesign", "--force", "--options", "runtime", "--sign", identity]
    argv.append("--timestamp=none" if identity == "-" else "--timestamp")
    if entitlements:
        argv += ["--entitlements", str(entitlements)]
    for i in range(0, len(paths), PER_CALL):
        call = [*argv, *map(str, paths[i : i + PER_CALL])]
        for attempt in range(1, 5):  # Apple's timestamp service fails now and then
            done = subprocess.run(call, capture_output=True, text=True)
            if done.returncode == 0:
                break
            print(done.stderr, file=sys.stderr)
            if attempt == 4 or "timestamp" not in done.stderr:
                sys.exit(f"sign_app: codesign exited {done.returncode}")
            time.sleep(15 * attempt)


def sign_files(identity: str, paths: list[Path], entitlements: Path) -> None:
    for path in paths:
        if state_sdk(path):
            print(f"  {path.name}: named no SDK, now the macOS version it is for")
    programs = [p for p in paths if is_program(p)]
    codesign(identity, [p for p in paths if p not in programs])
    codesign(identity, programs, entitlements)


def sign_jar(identity: str, jar: Path, entitlements: Path) -> int:
    names = code_in(jar)
    with tempfile.TemporaryDirectory() as tmp:
        with zipfile.ZipFile(jar) as z:
            paths = [Path(z.extract(name, tmp)) for name in names]
        sign_files(identity, paths, entitlements)
        # zip replaces these entries and leaves every other one as it was.
        subprocess.run(["zip", "-q", "-9", str(jar.resolve()), *names], cwd=tmp, check=True)
    # ciris_holon checks its JARs against the list beside them.
    sums = jar.parent / "SHA256SUMS"
    if sums.is_file():
        new = f"{hashlib.sha256(jar.read_bytes()).hexdigest()}  {jar.name}"
        lines = [new if line.split("  ", 1)[-1] == jar.name else line for line in sums.read_text().splitlines()]
        sums.write_text("\n".join(lines) + "\n")
    return len(names)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("app", type=Path)
    ap.add_argument("--identity", required=True, help="a Developer ID Application identity, or - for ad hoc")
    ap.add_argument("--entitlements", type=Path, default=Path(__file__).with_name("entitlements.plist"))
    a = ap.parse_args()
    code, jars = find(a.app)
    for jar in jars:
        print(f"{jar.name}: {sign_jar(a.identity, jar, a.entitlements)} signed inside")
    # The app's own executable is signed with the app, last.
    main_program = a.app / "Contents" / "MacOS" / "CIRIS"
    code = [p for p in code if p != main_program]
    sign_files(a.identity, code, a.entitlements)
    codesign(a.identity, [a.app], a.entitlements)
    print(f"{len(code)} files, {len(jars)} JARs and the app signed")
    subprocess.run(["codesign", "--verify", "--deep", "--strict", "--verbose=1", str(a.app)], check=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
