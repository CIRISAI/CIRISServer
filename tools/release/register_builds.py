#!/usr/bin/env python3
"""Register the file manifest of each released ciris-server wheel on the registry nodes (CIRISServer#1091).

A node checks its own installed files against its build's record: a `provenance:file_manifest:{target}` row signed by
this repository's PIPELINE key, with the pipeline's approval (`agent_files:build:{target}`) beside it. One record per
wheel: the files differ between platforms (Windows line endings, Linux's bundled libraries).

Two steps, run by `.github/workflows/register-builds.yml` in two jobs, so the key never sits beside code from a wheel:

    register_builds.py stage --version 0.7.7 --out STAGED      # no key: PyPI's wheels -> one manifest blob each
    register_builds.py register --version 0.7.7 --staged STAGED [--send]

`stage` downloads the RELEASED wheels of the version from PyPI, checks each against PyPI's sha256, unpacks every file a
wheel installs under its own top folders, whatever its name or extension (every top folder but `*.dist-info`, where pip
rewrites RECORD and adds files), reads the target the library names itself by (the framed
`ciris-self-manifest-target=<target>;` literal, src/self_manifest.rs), and writes the `ciris-file-manifest/1` blob with
`ciris-build-sign file-manifest`. Phone wheels are left out: the stores repackage the app (a node there answers
`not_checkable`). Nothing from a wheel is ever run.

`register` without --send reads the nodes and prints what it would do: it signs nothing and posts nothing. With --send,
every node is judged before any is written to:

  1. refuse a node older than 0.7.6 (it serves hashes in a form every released client reads as changed);
  2. stop when a node holds any row about the version and target with ANOTHER blob: two blobs under one version and
     target from one key refuse each other for good, and nothing repairs it;
  3. ask each node for its own draft, and stop unless it names the trust root (`CIRIS_PIPELINE_HEAD`) and the owner's
     acceptance (`CIRIS_PIPELINE_STANDS_ON`) this script signs over;
  4. sign the row and the approval once (one instant, whole seconds), check they are signed by the pipeline key
     (`CIRIS_PIPELINE_KEY`), and send the same statements to every node that does not already hold them standing;
  5. read each node back: the file-tree row and its approval stand, with the blob held.

The keys are read from files named by CIRIS_PIPELINE_ED25519_SEED_FILE and CIRIS_PIPELINE_MLDSA_SEED_FILE and are never
printed. The pipeline's identity is [`PIPELINE_KEY`] (the same key the server ships as `self_manifest::PIPELINE_HINT`;
`CIRIS_PIPELINE_KEY` overrides it). CIRIS_PIPELINE_HEAD and _STANDS_ON are public repository variables, set once the
ceremony grants the pipeline for `ciris-server`.

A wheel is refused when it would install a file at the top level of site-packages (no record can list it), or carries a
`*.data` folder (pip moves its contents elsewhere, outside the folders a record lists).

Limit, said where a person reads it: a `.pth` file in site-packages runs at Python's start and lies outside the folders
a record lists; no record can speak for it.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple

PROJECT = "ciris-server"
MIN_SERVER = (0, 7, 6)

#: One address per node. `registry.` and `api.registry.` spread over several and must not be used to write.
NODES = (
    "https://us.registry.ciris-services-1.ai",
    "https://eu.registry.ciris-services-1.ai",
    "http://108.61.242.236:4243",
)

PYPI = "https://pypi.org/pypi"
KEY_PREFIX = "urn:ietf:params:oauth:ckt:sha-256:"
MARKER = re.compile(rb"ciris-self-manifest-target=([A-Za-z0-9._-]{1,64});")
#: Platform tags of wheels no record is made for (the app stores repackage them).
PHONES = ("android", "ios")
#: The pipeline key the grant names (2026-12-22), after its `urn:…:sha-256:` prefix. Also shipped in the server as
#: `self_manifest::PIPELINE_HINT`, whom a node asks about.
PIPELINE_KEY = "ggFCZ2gKwZiTpH2VFO2ERpHrlSZQxj8Lk9yc17M6pP4"
#: The one top folder of a wheel that is not listed: pip rewrites RECORD and adds files there.
NOT_LISTED = ".dist-info"


class RegisterError(RuntimeError):
    """The build was not staged or registered; the message says where and why."""


# ─── HTTP and the tool ─────────────────────────────────────────────────────────


def _call(url: str, body: Optional[Dict[str, object]] = None) -> Tuple[int, object]:
    headers = {"Accept": "application/json", "Content-Type": "application/json", "User-Agent": "ciris-server-release"}
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(url, data=data, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=30) as r:  # noqa: S310 - fixed hosts above
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, None
    except (urllib.error.URLError, TimeoutError, ValueError) as e:
        raise RegisterError(f"{url}: {e}") from None


def _download(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "ciris-server-release"})
    try:
        with urllib.request.urlopen(request, timeout=300) as r:  # noqa: S310 - PyPI's own file URLs
            return r.read()
    except (urllib.error.URLError, TimeoutError) as e:
        raise RegisterError(f"{url}: {e}") from None


def _tool(argv: List[str]) -> str:
    done = subprocess.run(["ciris-build-sign", *argv], capture_output=True, text=True)
    if done.returncode != 0:
        raise RegisterError(f"ciris-build-sign {argv[0]}: {(done.stderr or done.stdout).strip()[-600:]}")
    return done.stdout.strip()


# ─── stage: PyPI's wheels -> one manifest blob each (no key) ───────────────────


def platform_tag(filename: str) -> str:
    return filename[: -len(".whl")].split("-")[-1]


def wheel_version(filename: str) -> str:
    return filename.split("-")[1]


def unpack(data: bytes, into: Path) -> List[str]:
    """Write the files a wheel installs into its package folders under `into`; the folders, sorted.

    Refused: an absolute path, `..`, a backslash or drive, a link, and a file at the top level (it would land loose in
    site-packages, outside every folder a record lists)."""
    folders = set()
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for info in z.infolist():
            name = info.filename
            if info.is_dir():
                continue
            parts = name.split("/")
            if name.startswith("/") or "\\" in name or ":" in parts[0] or any(p in ("", ".", "..") for p in parts):
                raise RegisterError(f"the wheel holds a path that is not plain: {name!r}")
            if stat.S_ISLNK(info.external_attr >> 16):
                raise RegisterError(f"the wheel holds a link: {name!r}")
            if len(parts) == 1:
                raise RegisterError(f"the wheel installs a loose file at the top: {name!r}")
            if parts[0].endswith(NOT_LISTED):
                continue
            if parts[0].endswith(".data"):
                raise RegisterError(f"the wheel carries {parts[0]}/, whose files pip moves outside every listed folder")
            folders.add(parts[0])
            out = into.joinpath(*parts)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(z.read(info))
    if not folders:
        raise RegisterError("the wheel installs no package folder")
    return sorted(folders)


def target_of(tree: Path) -> str:
    """The target the wheel's library names itself by. Read as bytes: nothing is run."""
    libs = sorted(p for p in (tree / "ciris_server").glob("_native*") if p.is_file())
    if not libs:
        raise RegisterError("no ciris_server/_native library in the wheel")
    found = {m.decode() for m in MARKER.findall(libs[0].read_bytes())}
    if len(found) != 1:
        raise RegisterError(f"{libs[0].name} names {sorted(found) or 'no target'}: a release before 0.7.7 cannot be registered")
    target = found.pop()
    if not target.startswith("wheel-"):
        raise RegisterError(f"{libs[0].name} names {target}, not a wheel's target")
    return target


def stage(version: str, out: Path) -> List[Dict[str, object]]:
    status, meta = _call(f"{PYPI}/{PROJECT}/{version}/json")
    if status != 200 or not isinstance(meta, dict):
        raise RegisterError(f"PyPI has no {PROJECT} {version} (answered {status})")
    (out / "blobs").mkdir(parents=True, exist_ok=True)
    entries: List[Dict[str, object]] = []
    for f in meta.get("urls", []):
        name = str(f.get("filename", ""))
        if f.get("packagetype") != "bdist_wheel":
            continue
        if any(p in platform_tag(name) for p in PHONES):
            print(f"{name}: a phone wheel, no record (the store repackages it)")
            continue
        if wheel_version(name) != version:
            raise RegisterError(f"{name} is not version {version}")
        data = _download(str(f["url"]))
        want = str(f.get("digests", {}).get("sha256", ""))
        got = hashlib.sha256(data).hexdigest()
        if not want or got != want:
            raise RegisterError(f"{name}: sha256 {got[:16]}…, PyPI says {want[:16] or 'nothing'}…")
        with tempfile.TemporaryDirectory() as tmp:
            tree = Path(tmp)
            folders = unpack(data, tree)
            target = target_of(tree)
            if any(e["target"] == target for e in entries):
                raise RegisterError(f"two wheels of {version} name the target {target}")
            blob = out / "blobs" / f"{target}.blob"
            _tool(["file-manifest", "--tree", str(tree), "--tree-include", *folders, "--project", PROJECT,
                   "--version", version, "--target", target, "-o", str(blob)])  # fmt: skip
            files = sum(1 for p in tree.rglob("*") if p.is_file())
        raw = blob.read_bytes()
        entries.append({"wheel": name, "wheel_sha256": got, "target": target, "folders": folders, "files": files,
                        "blob": blob.name, "blob_sha256": hashlib.sha256(raw).hexdigest(), "blob_size": len(raw)})  # fmt: skip
        print(f"{name}: {target}, {files} files in {', '.join(folders)}")
    if not entries:
        raise RegisterError(f"PyPI lists no desktop or server wheel of {version}")
    (out / "index.json").write_text(json.dumps({"version": version, "wheels": entries}, indent=2))
    return entries


# ─── register: sign and send what `stage` made (holds the key) ─────────────────


def check_node(node: str) -> None:
    status, body = _call(f"{node}/health")
    version = str(body.get("version", "")) if isinstance(body, dict) else ""
    found = re.match(r"(\d+)\.(\d+)\.(\d+)", version)
    if status != 200 or not found:
        raise RegisterError(f"{node}: /health answered {status} with version {version!r}")
    if tuple(int(n) for n in found.groups()) < MIN_SERVER:
        raise RegisterError(f"{node} runs {version}; builds are registered on 0.7.6 and later")


def rows(node: str, version: str, target: str) -> List[Dict[str, object]]:
    status, body = _call(f"{node}/v1/builds/{PROJECT}/{version}?target={target}")
    listed = body.get("rows") if isinstance(body, dict) else None
    if status != 200 or not isinstance(listed, list):
        raise RegisterError(f"{node}: listing the rows of {version} {target} answered {status}")
    return [r for r in listed if isinstance(r, dict)]


def check_rows(node: str, version: str, target: str, ours: str) -> None:
    """Every row `node` holds about this build, standing or not, names the blob about to be sent."""
    others = [r for r in rows(node, version, target) if r.get("manifest_hash") != ours]
    if others:
        raise RegisterError(f"{node} holds {len(others)} row(s) about {version} {target} with another blob than "
                            f"{ours[:16]}…; sending this one would lose the version on every node")  # fmt: skip


def stands(node: str, version: str, target: str, ours: str) -> bool:
    """The file-tree row and its approval stand on `node`, naming our blob, with the blob held."""

    def kind(k: str) -> bool:
        return any(r.get("kind") == k and r.get("stands") is True and r.get("blob_held") is True
                   and r.get("manifest_hash") == ours for r in rows(node, version, target))  # fmt: skip

    return kind("file_manifest") and kind("build_approval")


def public(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise RegisterError(f"{name} is not set (a public value, set once the pipeline is granted for {PROJECT})")
    return value


def check_draft(node: str, version: str, target: str, blob: Path, key: str, head: str, stands_on: str) -> None:
    """The node's own draft of this row names the trust root and the acceptance this script signs over."""
    data = blob.read_bytes()
    ask: Dict[str, object] = {"kind": "file_manifest", "project": PROJECT, "version": version, "target": target,
                              "manifest_hash": hashlib.sha256(data).hexdigest(), "manifest_size": len(data),
                              "pipeline_key_id": KEY_PREFIX + key, "cites": []}  # fmt: skip
    status, body = 0, None
    for _ in range(12):
        status, body = _call(f"{node}/v1/builds/draft", ask)
        if status != 202:  # 202: the node is still fetching a row it needs
            break
        time.sleep(5)
    payload = str(body.get("payload", "")) if isinstance(body, dict) else ""
    missing = [name for name, row in (("trust root", head), ("acceptance", stands_on)) if row not in payload]
    if status != 200 or missing:
        raise RegisterError(f"{node}: its draft answered {status} and does not name our {' and '.join(missing) or 'row'}; "
                            "CIRIS_PIPELINE_HEAD or CIRIS_PIPELINE_STANDS_ON is out of date")  # fmt: skip


def check_signer(statement: bytes, key: str) -> None:
    found = {m.decode() for m in re.findall(re.escape(KEY_PREFIX.encode()) + rb"([\w-]{43})", statement)}
    if found != {key}:
        raise RegisterError(f"signed by {sorted(found) or 'no key this can read'}, not by the pipeline key {key}")


def _keys() -> List[str]:
    out = []
    for flag, name in (("--ed25519-seed", "CIRIS_PIPELINE_ED25519_SEED_FILE"), ("--mldsa-secret", "CIRIS_PIPELINE_MLDSA_SEED_FILE")):
        path = os.environ.get(name, "")
        if not path or not Path(path).is_file():
            raise RegisterError(f"{name} names no file")
        out += [flag, path]
    return out


def register(version: str, staged: Path, nodes: List[str], send: bool) -> None:
    index = json.loads((staged / "index.json").read_text())
    if index.get("version") != version:
        raise RegisterError(f"{staged} holds {index.get('version')}, not {version}")
    wheels = index["wheels"]
    for e in wheels:
        raw = (staged / "blobs" / e["blob"]).read_bytes()
        if hashlib.sha256(raw).hexdigest() != e["blob_sha256"]:
            raise RegisterError(f"{e['blob']} is not the blob the staging job made")
    for node in nodes:
        check_node(node)
        for e in wheels:
            check_rows(node, version, e["target"], e["blob_sha256"])
    if not send:
        for e in wheels:
            todo = [n for n in nodes if not stands(n, version, e["target"], e["blob_sha256"])]
            print(f"{version} {e['target']}: {e['files']} files; would register on {todo or 'no node (all stand)'}")
        print("dry run: nothing signed, nothing sent")
        return

    key = os.environ.get("CIRIS_PIPELINE_KEY", "").strip() or PIPELINE_KEY
    head, stands_on = public("CIRIS_PIPELINE_HEAD"), public("CIRIS_PIPELINE_STANDS_ON")
    for node in nodes:
        for e in wheels:
            check_draft(node, version, e["target"], staged / "blobs" / e["blob"], key, head, stands_on)
    made_ms = int(time.time()) * 1000
    with tempfile.TemporaryDirectory() as tmp:
        for e in wheels:
            target, ours, blob = e["target"], e["blob_sha256"], staged / "blobs" / e["blob"]
            statement = Path(tmp) / f"{target}.cose"
            row = ["register-edition2", "--project", PROJECT, "--version", version, "--target", target,
                   "--tree-manifest", str(blob), "--approve", *_keys(), "--head", head, "--stands-on", stands_on,
                   "--asserted-at", str(made_ms), "--statement-output", str(statement)]  # fmt: skip
            _tool([*row, "--dry-run"])
            check_signer(statement.read_bytes(), key)
            check_signer(Path(f"{statement}.approval").read_bytes(), key)
            print(f"{version} {target}: signed by the pipeline key, and checked")
            for node in nodes:
                if stands(node, version, target, ours):
                    print(f"  {node}: already stands")
                    continue
                _tool([*row, "--server", node])
                if not stands(node, version, target, ours):
                    raise RegisterError(f"{node}: registered {version} {target}, but it does not read back standing")
                print(f"  {node}: registered and read back")


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="step", required=True)
    s = sub.add_parser("stage", help="PyPI's wheels -> one manifest blob each (no key)")
    s.add_argument("--version", required=True)
    s.add_argument("--out", required=True, type=Path)
    r = sub.add_parser("register", help="sign and send what `stage` made")
    r.add_argument("--version", required=True)
    r.add_argument("--staged", required=True, type=Path)
    r.add_argument("--node", action="append", help="default: every registry node")
    r.add_argument("--send", action="store_true", help="register; without it, read the nodes and print only")
    args = ap.parse_args(argv)
    if not re.fullmatch(r"\d+\.\d+\.\d+", args.version):
        ap.error("--version is X.Y.Z")
    try:
        if args.step == "stage":
            stage(args.version, args.out)
        else:
            register(args.version, args.staged, args.node or list(NODES), args.send)
    except RegisterError as e:
        print(f"::error::{e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
