"""A drill signed on a holder's own device, end to end (CIRISServer#1049, #1050).

Every node boots on a THROWAWAY trust root minted by `tools/genesis-ceremony
dry-run --rehearsal-keys --family humanity-accord` (its holders' keys exist
only under this run's work directory), through the test-anchor hook
CIRIS_TEST_GENESIS_BUNDLE. The family is the accord's own name because a node
drafts every invocation for `humanity-accord`. The real trust root is in no
store here and no node dials outside this machine.

  CIRIS_HARNESS_CEREMONY_TOOL   the genesis-ceremony binary

The scripted "token" is holder A1's rehearsal Ed25519 seed: this file signs the
bytes the node's draft names with it (RFC 8032, PureEdDSA), as the app's NFC
signer would on the YubiKey's slot 9c. The "stick" is A1's rehearsal ML-DSA-65
seed file, sent for the one call. The harness reaches every node from
loopback, which is the only place a node takes a seed (the node on the
holder's own device); the two-signature form needs ML-DSA-65 here, which
this harness does not carry, and is proven by `tests/accord_reads.rs`.

Asked: are the routes named in `features`; does the drill drafted on alice's
node, signed here and submitted, get admitted; is a replay and a wrong
signature refused by name; does the drill show in the history of every node
(the row reaches every node), and is the waiting read served.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Tuple

from ciris_harness.server.mesh import MeshError, Node, wait_for
from ciris_harness.server.scenarios import Ctx

ARRIVE_S = 120.0
PATTERNS = r"accord|drill|refus|holder|waiting"
FEATURES = ("accord:waiting", "accord:history")
# Not named until the owner decides the submit's shape (#1049).
NOT_YET = ("accord:drill:device", "accord:halt:device")


# ── the scripted token: Ed25519 (RFC 8032 section 6) ────────────────────────
# The harness depends on PyYAML alone, so the reference implementation is
# used where `cryptography` is not installed. It signs one message per run.

_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)


def _inv(x: int) -> int:
    return pow(x, _P - 2, _P)


def _add(a: Tuple[int, int, int, int], b: Tuple[int, int, int, int]) -> Tuple[int, int, int, int]:
    x1, y1, z1, t1 = a
    x2, y2, z2, t2 = b
    aa = (y1 - x1) * (y2 - x2) % _P
    bb = (y1 + x1) * (y2 + x2) % _P
    cc = t1 * 2 * _D * t2 % _P
    dd = z1 * 2 * z2 % _P
    e, f, g, h = bb - aa, dd - cc, dd + cc, bb + aa
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _mul(s: int, pt: Tuple[int, int, int, int]) -> Tuple[int, int, int, int]:
    q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            q = _add(q, pt)
        pt = _add(pt, pt)
        s >>= 1
    return q


def _recover_x(y: int, sign: int) -> int:
    x2 = (y * y - 1) * _inv(_D * y * y + 1) % _P
    if x2 == 0:
        return 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = x * _SQRT_M1 % _P
    if (x & 1) != sign:
        x = _P - x
    return x


_GY = 4 * _inv(5) % _P
_GX = _recover_x(_GY, 0)
_G = (_GX, _GY, 1, _GX * _GY % _P)


def _compress(pt: Tuple[int, int, int, int]) -> bytes:
    zi = _inv(pt[2])
    x, y = pt[0] * zi % _P, pt[1] * zi % _P
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def _expand(seed: bytes) -> Tuple[int, bytes]:
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def ed25519_public(seed: bytes) -> bytes:
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    except ImportError:
        return _compress(_mul(_expand(seed)[0], _G))


def ed25519_sign(seed: bytes, msg: bytes) -> bytes:
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        return Ed25519PrivateKey.from_private_bytes(seed).sign(msg)
    except ImportError:
        pass
    a, prefix = _expand(seed)
    pub = _compress(_mul(a, _G))
    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % _L
    rr = _compress(_mul(r, _G))
    h = int.from_bytes(hashlib.sha512(rr + pub + msg).digest(), "little") % _L
    return rr + int.to_bytes((r + h * a) % _L, 32, "little")


# ── stages ──────────────────────────────────────────────────────────────────


def _tool(*args: str) -> str:
    tool = os.environ.get("CIRIS_HARNESS_CEREMONY_TOOL", "")
    if not Path(tool).is_file():
        raise MeshError("set CIRIS_HARNESS_CEREMONY_TOOL to the genesis-ceremony binary")
    got = subprocess.run([tool, *args], capture_output=True, text=True, timeout=120)
    if got.returncode != 0:
        raise MeshError(f"genesis-ceremony {args[0]} exited {got.returncode}: {got.stderr[-600:]}")
    return got.stdout


def stage_root(ctx: Ctx) -> None:
    """Mint a throwaway trust root, with its holders' rehearsal keys, under the
    accord's own family name, and point every node of this run at it."""
    out = Path(ctx.mesh.work) / "root"
    _tool("dry-run", "--out", str(out), "--rehearsal-keys", "--family", "humanity-accord",
          "--seat", "canonical-1=127.0.0.1:9")
    pkg = out / "package"
    terms = json.loads((pkg / "terms.json").read_text())
    body = {"statements": [p.read_bytes().hex() for p in sorted(pkg.glob("*.cose"))],
            "attestation_root": next(out.glob("*.der")).read_bytes().hex(), "object_id": terms["bundle_object_id"]}
    (out / "v1.json").write_text(json.dumps(body))
    os.environ["CIRIS_TESTING_MODE"] = "true"
    os.environ["CIRIS_TEST_GENESIS_BUNDLE"] = str(out / "v1.json")
    ctx.values["keys"] = out / "rehearsal-keys"
    ctx.step("accord_device:mint", proves="a throwaway trust root whose holders can sign here", root=body["object_id"][:12])


def _holder(ctx: Ctx, who: str) -> Dict[str, Any]:
    k = ctx.values["keys"]
    pub = json.loads((k / f"{who}.public.json").read_text())
    return {"pub": pub, "ed_seed": (k / f"{who}.ed25519.seed").read_bytes(),
            "stick": (k / f"{who}.mldsa65.seed").read_bytes()}


def _draft(ctx: Ctx, n: Node, a1: Dict[str, Any], label: str) -> Dict[str, Any]:
    st, d = n.api("POST", "/v1/accord/drill/draft", {"ed25519_public_hex": a1["pub"]["ed25519_pub_hex"]})
    ok = st == 200 and d.get("holder") == a1["pub"]["identity_ref"]
    ctx.step(f"accord_device:draft:{label}", ok=ok, status=st, holder=str(d.get("holder"))[:24],
             shown=d.get("show"), proves="the node drafts the drill for the seated holder named by the token's key")
    if not ok:
        ctx.step.fail(f"accord_device:draft_NOT:{label}", "the drill was not drafted for A1", [n], PATTERNS, body=str(d)[:400])
        raise MeshError(f"drill draft: {st} {str(d)[:300]}")
    return d


def _submit(n: Node, d: Dict[str, Any], a1: Dict[str, Any], signature: bytes) -> Tuple[int, Any]:
    return n.api("POST", "/v1/accord/drill/submit", {
        "draft_id": d["draft_id"],
        "ed25519_public_hex": a1["pub"]["ed25519_pub_hex"],
        "ed25519_signature_hex": signature.hex(),
        "mldsa_seed_file_base64": base64.b64encode(a1["stick"]).decode(),
    })


def stage_drill(ctx: Ctx) -> None:
    a, b = ctx.pair()
    a1 = _holder(ctx, "A1")
    if ed25519_public(a1["ed_seed"]).hex() != a1["pub"]["ed25519_pub_hex"]:
        raise MeshError("the scripted token's Ed25519 does not reproduce A1's public key: this file's signer is wrong")

    # The routes are named, so the app can gate on them.
    st, conf = a.api("GET", "/v1/federation/conformance", token=None)
    feats = ((conf or {}).get("data") or conf or {}).get("features") or []
    missing = [f for f in FEATURES if f not in feats]
    early = [f for f in NOT_YET if f in feats]
    ctx.step("accord_device:features", ok=not missing and not early, status=st, missing=missing, named_early=early)
    if missing or early:
        ctx.step.fail("accord_device:features_NOT", "features names the reads, and not the device acts yet", [a], PATTERNS,
                      missing=missing, named_early=early)

    # Draft, sign on the "token", submit with the "stick".
    d = _draft(ctx, a, a1, "first")
    to_sign = bytes.fromhex(d["sign"]["message_representative_hex"])
    st, got = _submit(a, d, a1, ed25519_sign(a1["ed_seed"], to_sign))
    ok = st == 200 and got.get("family") == "invocation" and got.get("latched") is False
    ctx.step("accord_device:submit", ok=ok, status=st, row=str(got.get("row_id"))[:16],
             proves="the node verifies the token's half, signs the stick's half, assembles and admits the drill")
    if not ok:
        ctx.step.fail("accord_device:submit_NOT", "the drill signed on the device was not admitted", [a], PATTERNS, body=str(got)[:400])
        raise MeshError(f"drill submit: {st} {str(got)[:300]}")
    row = got["row_id"]

    # A replay and a wrong signature, each refused by its own name.
    st, r = _submit(a, d, a1, ed25519_sign(a1["ed_seed"], to_sign))
    ctx.step("accord_device:replay", ok=(st, r.get("reason_id")) == (409, "accord.device.already_submitted"), status=st, reason=r.get("reason_id"))
    if (st, r.get("reason_id")) != (409, "accord.device.already_submitted"):
        ctx.step.fail("accord_device:replay_NOT", "a replayed submit was not refused", [a], PATTERNS, body=str(r)[:300])
    d2 = _draft(ctx, a, a1, "second")
    st, r = _submit(a, d2, a1, ed25519_sign(a1["ed_seed"], b"not the drafted bytes"))
    ctx.step("accord_device:bad_signature", ok=(st, r.get("reason_id")) == (422, "accord.device.bad_signature"), status=st, reason=r.get("reason_id"))
    if (st, r.get("reason_id")) != (422, "accord.device.bad_signature"):
        ctx.step.fail("accord_device:bad_signature_NOT", "a wrong signature was not refused", [a], PATTERNS, body=str(r)[:300])

    # The drill reaches every node and is in each one's history.
    def in_history(n: Node) -> Any:
        st, h = n.api("GET", "/v1/accord/events", token=None)
        if st != 200:
            return None
        return next((e for e in h.get("events") or [] if e.get("row_id") == row and e.get("kind") == "drill"), None)

    for n in ctx.mesh.nodes.values():
        try:
            ev = wait_for(f"the drill in {n.name}'s history", lambda n=n: in_history(n), ARRIVE_S)
            ctx.step(f"accord_device:history:{n.name}", signer=str(ev.get("signer"))[:24], holder=ev.get("signer_holder"),
                     proves="the drill row reached this node and its history shows it")
        except MeshError as e:
            ctx.step.fail(f"accord_device:history_NOT:{n.name}", "the drill is not in this node's history", [n], PATTERNS, error=str(e)[:300])

    # The waiting read answers over the owner's session.
    st, w = a.api("GET", "/v1/accord/waiting?keys=" + a1["pub"]["identity_ref"])
    ctx.step("accord_device:waiting", ok=st == 200, status=st, count=(w or {}).get("count"),
             proves="what waits on A1 and on alice is read over her session")
    if st != 200:
        ctx.step.fail("accord_device:waiting_NOT", "the waiting read was not answered", [a], PATTERNS, body=str(w)[:300])


STAGES = {"accord_device_root": stage_root, "accord_device_drill": stage_drill}
SCENARIOS: Dict[str, Tuple[str, List[str]]] = {
    "accord_drill_device": ("pair", ["accord_device_root", "boot", "claim", "accord_device_drill"]),
}
PLANS = {
    "accord_device_root": "mint a throwaway trust root (family humanity-accord) with rehearsal keys",
    "accord_device_drill": "A1's drill drafted on alice's node, signed by a scripted token, admitted, seen on every node",
}
