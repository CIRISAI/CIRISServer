#!/usr/bin/env python3
"""Retire a CIRIS 0.5 home's keys into one password-sealed bundle before 0.6.

Server 0.6 is a fresh genesis: no 0.5 key carries. Before the 0.6 node starts
over a 0.5 home, this tool:

1. Finds every key artifact in the home (logs excluded).
2. SOFTWARE keys (`{alias}.master.key` + `{alias}.{key_id}.blob`, verify's
   software tier): decrypts each blob (AES-256-GCM, key = HKDF-SHA256(salt
   "CIRIS-blob-storage-v1", master, info key_id)) and puts the plaintext in
   the bundle. Plain key files (`*.seed`, `*.key`, Reticulum identities,
   `*.secret.enc`) go in as they are.
3. HARDWARE keys (TPM plugin `*.tpmplugin_seal*` / `*.tpmp_blob`, pre-v8
   `*.tpm_seal` / `*.tpm_blob`, a blob with no software master, and
   `tpm-*` federation key records): the secret never leaves the hardware, so
   the bundle holds a POINTER (path, alias, tier, the record) and a note to
   retire it after RETIRE_DAYS. A `<file>.RETIRE_AFTER` note is written beside
   each hardware artifact. Hardware artifacts are NOT deleted.
4. Seals the bundle: scrypt(password) → AES-256-GCM, written to
   `<home>/legacy-keys-0.5.ciris-bundle`, then OPENS it again and checks every
   entry's sha256 before anything is deleted.
5. With --delete: removes the bundled software key files (blobs, masters,
   plain keys). A manifest with no secret material,
   `<home>/legacy-keys-0.5.manifest.json`, lists what was bundled, deleted,
   and pointed to.

    legacy_key_bundle.py seal --home H [--password P] [--delete]
    legacy_key_bundle.py open --home H [--password P] [--extract DIR]

The default password is CIRIS_WIPE! (the maintainer's choice for the ~10
early homes; nothing serious is held). It never prints key material.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

FORMAT = "ciris-legacy-key-bundle/1"
BUNDLE = "legacy-keys-0.5.ciris-bundle"
MANIFEST = "legacy-keys-0.5.manifest.json"
DEFAULT_PASSWORD = "CIRIS_WIPE!"
RETIRE_DAYS = 30
SCRYPT = {"n": 2**17, "r": 8, "p": 1}
SKIP_DIRS = {"logs"}
HW_SUFFIXES = (".tpmp_blob", ".tpm_blob")
HW_MARKERS = (".tpmplugin_seal", ".tpm_seal", ".tpm_softfallback")
PLAIN_SUFFIXES = (".seed", ".rid", ".rid.transit-kex", ".secret.enc", ".p256.key")


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def blob_key(master: bytes, key_id: str) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=b"CIRIS-blob-storage-v1",
                info=key_id.encode()).derive(master)


def unseal_blob(master: bytes, key_id: str, blob: bytes) -> bytes:
    return AESGCM(blob_key(master, key_id)).decrypt(blob[:12], blob[12:], None)


def walk(home: Path):
    for root, dirs, files in os.walk(home):
        rel = Path(root).relative_to(home)
        if rel.parts and rel.parts[0] in SKIP_DIRS:
            dirs[:] = []
            continue
        for f in files:
            yield Path(root) / f


def classify(home: Path):
    """→ (software, plain, hardware, masters) lists of dicts/paths."""
    files = [p for p in walk(home) if p.name not in (BUNDLE, MANIFEST) and not p.name.endswith(".RETIRE_AFTER")]
    masters = {p for p in files if p.name.endswith(".master.key")}
    master_alias = {(p.parent, p.name[: -len(".master.key")]): p for p in masters}
    software, plain, hardware = [], [], []
    for p in files:
        n = p.name
        if p in masters:
            continue
        if any(m in n for m in HW_MARKERS) or n.endswith(HW_SUFFIXES):
            hardware.append({"path": p, "tier": "tpm", "why": "hardware seal (the key lives in the TPM)"})
            continue
        if n.endswith(".blob"):
            # longest alias with a master beside it
            alias = None
            parts = n[: -len(".blob")].split(".")
            for i in range(len(parts) - 1, 0, -1):
                a = ".".join(parts[:i])
                if (p.parent, a) in master_alias:
                    alias = a
                    break
            if alias is None:
                hardware.append({"path": p, "tier": "platform_or_orphan",
                                 "why": "a blob with no software master beside it (platform-sealed, or its master is gone)"})
            else:
                software.append({"path": p, "alias": alias, "key_id": n[len(alias) + 1: -len(".blob")],
                                 "master": master_alias[(p.parent, alias)]})
            continue
        if n.endswith(PLAIN_SUFFIXES) or (n.endswith(".key") and not n.endswith(".master.key")) \
                or (n == "transport_identity" and "reticulum_storage" in p.parts):
            plain.append(p)
            continue
        if "federation_key_record" in p.parts and n.startswith("tpm-") and n.endswith(".json"):
            hardware.append({"path": p, "tier": "tpm_record",
                             "why": "a federation key record for a TPM-held owner key (public; the secret is in the TPM)"})
    return software, plain, hardware, sorted(masters)


def seal_bytes(password: str, payload: bytes) -> bytes:
    salt, nonce = os.urandom(16), os.urandom(12)
    key = Scrypt(salt=salt, length=32, **SCRYPT).derive(password.encode())
    header = {"format": FORMAT, "kdf": "scrypt", "kdf_params": SCRYPT,
              "salt": base64.b64encode(salt).decode(), "cipher": "AES-256-GCM",
              "nonce": base64.b64encode(nonce).decode()}
    h = json.dumps(header, sort_keys=True).encode()
    ct = AESGCM(key).encrypt(nonce, payload, h)  # the header is bound as AAD
    return h + b"\n" + ct


def open_bytes(password: str, data: bytes) -> dict:
    h, ct = data.split(b"\n", 1)
    header = json.loads(h)
    if header.get("format") != FORMAT:
        raise SystemExit(f"not a {FORMAT} file")
    key = Scrypt(salt=base64.b64decode(header["salt"]), length=32, **header["kdf_params"]).derive(password.encode())
    return json.loads(AESGCM(key).decrypt(base64.b64decode(header["nonce"]), ct, h))


def cmd_seal(a):
    home = Path(a.home).expanduser().resolve()
    out = home / BUNDLE
    if out.exists():
        raise SystemExit(f"{out} already exists; refusing to overwrite (open it, or move it aside)")
    software, plain, hardware, masters = classify(home)
    now = dt.datetime.now(dt.timezone.utc)
    retire = (now + dt.timedelta(days=RETIRE_DAYS)).date().isoformat()
    src_version = None
    try:
        src_version = json.loads((home / "install.json").read_text()).get("version")
    except Exception:
        pass
    entries, undecryptable, deletable = [], [], []
    for s in software:
        p, m = s["path"], s["master"]
        blob, master = p.read_bytes(), m.read_bytes()
        try:
            pt = unseal_blob(master, s["key_id"], blob)
            entries.append({"path": str(p.relative_to(home)), "kind": "software_key", "alias": s["alias"],
                            "key_id": s["key_id"], "sha256": sha(pt), "data_b64": base64.b64encode(pt).decode()})
            deletable.append(p)
        except Exception:
            # Keep it recoverable: the raw blob AND its master go in.
            undecryptable.append(str(p.relative_to(home)))
            for q, kind in ((p, "software_blob_raw"), (m, "software_master_raw")):
                b = q.read_bytes()
                entries.append({"path": str(q.relative_to(home)), "kind": kind, "alias": s["alias"],
                                "key_id": s["key_id"], "sha256": sha(b), "data_b64": base64.b64encode(b).decode()})
            deletable.append(p)
    for p in plain:
        b = p.read_bytes()
        entries.append({"path": str(p.relative_to(home)), "kind": "plain_key", "sha256": sha(b),
                        "data_b64": base64.b64encode(b).decode()})
        deletable.append(p)
    deletable += masters  # every blob under them is bundled (decrypted or raw beside its master)
    pointers = []
    for h in hardware:
        p = h["path"]
        note = {"retire_after": retire, "tier": h["tier"], "why": h["why"],
                "says": f"Retired by the 0.6 upgrade on {now.date().isoformat()}. "
                        f"This key is held in hardware and was not exported. Retire or delete it after {retire}."}
        rec = None
        if h["tier"] == "tpm_record":
            try:
                rec = json.loads(p.read_text())
            except Exception:
                rec = None
        pointers.append({"path": str(p.relative_to(home)), **note, "record": rec})
    bundle = {"format": FORMAT, "created_at": now.isoformat(), "source_version": src_version,
              "home": str(home), "keys": entries, "hardware": pointers, "undecryptable": undecryptable}
    out.write_bytes(seal_bytes(a.password, json.dumps(bundle).encode()))
    os.chmod(out, 0o600)
    # Re-open and check before anything is deleted.
    back = open_bytes(a.password, out.read_bytes())
    for e in back["keys"]:
        if sha(base64.b64decode(e["data_b64"])) != e["sha256"]:
            raise SystemExit(f"bundle check failed at {e['path']}; nothing deleted")
    for h in hardware:
        if a.delete:
            nf = h["path"].with_name(h["path"].name + ".RETIRE_AFTER")
            nf.write_text(json.dumps({"retire_after": retire, "tier": h["tier"], "why": h["why"]}, indent=1))
    deleted = []
    if a.delete:
        for p in deletable:
            try:
                p.unlink()
                deleted.append(str(p.relative_to(home)))
            except FileNotFoundError:
                pass
    manifest = {
        "format": FORMAT, "created_at": now.isoformat(), "source_version": src_version,
        "bundle": BUNDLE, "bundle_sha256": sha(out.read_bytes()),
        "bundled": [{k: e[k] for k in ("path", "kind", "sha256")} for e in entries],
        "undecryptable_kept_raw": undecryptable,
        "hardware": [{k: v for k, v in pp.items() if k != "record"} for pp in pointers],
        "deleted": deleted, "delete_requested": bool(a.delete),
    }
    (home / MANIFEST).write_text(json.dumps(manifest, indent=1))
    kinds = {}
    for e in entries:
        kinds[e["kind"]] = kinds.get(e["kind"], 0) + 1
    print(json.dumps({"bundle": str(out), "keys": kinds, "undecryptable": len(undecryptable),
                      "hardware_pointers": len(pointers), "deleted": len(deleted),
                      "retire_after": retire}, indent=1))


def cmd_open(a):
    home = Path(a.home).expanduser().resolve()
    b = open_bytes(a.password, (home / BUNDLE).read_bytes())
    bad = [e["path"] for e in b["keys"] if sha(base64.b64decode(e["data_b64"])) != e["sha256"]]
    print(json.dumps({"format": b["format"], "created_at": b["created_at"], "source_version": b["source_version"],
                      "keys": len(b["keys"]), "hardware": len(b["hardware"]), "sha_mismatch": bad}, indent=1))
    if a.extract:
        d = Path(a.extract)
        d.mkdir(parents=True, exist_ok=True, mode=0o700)
        for e in b["keys"]:
            q = d / e["path"]
            q.parent.mkdir(parents=True, exist_ok=True)
            q.write_bytes(base64.b64decode(e["data_b64"]))
            os.chmod(q, 0o600)
        print(f"extracted {len(b['keys'])} files under {d}")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("seal", "open"):
        s = sub.add_parser(name)
        s.add_argument("--home", required=True)
        s.add_argument("--password", default=os.environ.get("CIRIS_WIPE_PASSWORD", DEFAULT_PASSWORD))
        if name == "seal":
            s.add_argument("--delete", action="store_true", help="delete the bundled software key files")
        else:
            s.add_argument("--extract", help="write the bundled key files under this directory")
    a = ap.parse_args(argv)
    (cmd_seal if a.cmd == "seal" else cmd_open)(a)


if __name__ == "__main__":
    sys.exit(main())
