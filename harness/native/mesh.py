"""A native 0.6 mesh: N `ciris-server` processes on 127.0.0.1, no Docker.

Each node is one process started as 0.6 starts it:

    ciris-server --home H --listen 127.0.0.1:P --bootstrap <host:port,...|none>

The read API binds P+1. `--bootstrap` IS the node's dial set (0.6 bakes no
canonical hints), so a harness node dials exactly the nodes the topology names
and never the live canonical. Every node gets an explicit `--bootstrap`, even
when it is `none`.

CANONICAL FIRST. A topology names its canonical node(s); the mesh boots them
first and every other node bootstraps to them (plus any direct dials the
topology adds). A production binary carries the REAL genesis, so a harness
canonical is the mesh's rendezvous and relay, not a trust root of its own; see
FSD/SERVER_0_6_HARNESS.md §2 for why a synthetic-root canonical is not
available on 0.6.

A taken mesh port does not stop a 0.6 node: it logs "mesh: host-side start
step failed … Address already in use" and serves its HTTP API with no mesh.
`Node.start` reads for that line and fails the step by name.

Everything here is a library: `scenarios.py` composes it, `__main__` runs it.
"""
from __future__ import annotations

import base64
import json
import os
import re
import shlex
import shutil
import signal
import socket
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

HARNESS = Path(__file__).resolve().parent
REPO = HARNESS.parent.parent

# Ports this harness may use (other sessions on the box hold 4243, 4350s,
# 4450s, 4550s). A node takes a pair: P (mesh) and P+1 (read API).
# HARNESS_PORT_LO / HARNESS_PORT_HI give a run its own band, so scenarios can
# run side by side (tools/harness_lanes.sh): a port is checked free before the
# node binds it, so two runs in one band can pick the same pair.
PORT_LO = int(os.environ.get("HARNESS_PORT_LO", "4600"))
PORT_HI = int(os.environ.get("HARNESS_PORT_HI", "4799"))


class MeshError(RuntimeError):
    """A step could not do what it says. Carries the evidence, never a guess."""


def port_pair_free(p: int, host: str = "127.0.0.1") -> bool:
    """`p` and `p + 1` are free on loopback, and on `host` when that is
    another address (a field peer listens on the LAN address)."""
    for addr in dict.fromkeys(("127.0.0.1", host)):
        for q in (p, p + 1):
            for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                with socket.socket(socket.AF_INET, kind) as s:
                    # As a server binds: a port whose old connections sit in
                    # TIME_WAIT (a node just stopped) is free to listen on again.
                    if kind == socket.SOCK_STREAM:
                        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    try:
                        s.bind((addr, q))
                    except OSError:
                        return False
    return True


def http(method: str, url: str, token: Optional[str] = None, body: Any = None,
         timeout: float = 60.0, raw: bool = False) -> Tuple[int, Any]:
    """(status, parsed JSON | bytes when raw). A transport failure is status 0."""
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(url, method=method, data=data, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            payload, status = r.read(), r.status
    except urllib.error.HTTPError as e:
        payload, status = e.read(), e.code
    except Exception as e:  # noqa: BLE001 — a result, not a crash
        return 0, {"detail": repr(e)[:300]}
    if raw:
        return status, payload
    try:
        return status, json.loads(payload.decode() or "{}")
    except Exception:  # noqa: BLE001
        return status, {"raw": payload[:300].decode(errors="replace")}


def wait_for(what: str, probe: Callable[[], Any], timeout: float, every: float = 2.0) -> Any:
    """Poll `probe` until it returns something truthy; raise naming `what`."""
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if last:
            return last
        time.sleep(every)
    raise MeshError(f"timed out after {timeout:.0f}s waiting for {what} (last: {str(last)[:300]})")


_ANSI = re.compile(r"\x1b\[[0-9;]*m")


def _strip_ansi(s: str) -> str:
    return _ANSI.sub("", s)


# ── one node ────────────────────────────────────────────────────────────────


MESH_PORT_TAKEN = r"mesh: host-side start step failed"


@dataclass
class Node:
    name: str
    binary: Path
    home: Path
    port: int
    log_path: Path
    canonical: bool = False
    dial: List[str] = field(default_factory=list)
    env: Dict[str, str] = field(default_factory=dict)
    # `fold`: boot the way agent 3.0 does (harness/native/fold_node.py under
    # a Python whose `ciris_server` is the 0.6 wheel), not the binary.
    fold: bool = False
    fold_python: str = ""
    # `hidden`: the node publishes NO dial hint (it listens on the unspecified
    # address, for which the server writes none), so no other node can attach
    # to it: every link to it crosses a transport node, as behind NAT.
    hidden: bool = False
    # `host`: the address the mesh listens on and publishes as its dial hint.
    # Loopback keeps a node inside this machine; a LAN address makes it
    # reachable by a real device (harness/native/peer.py).
    host: str = "127.0.0.1"
    # `production_mesh`: start with NO --bootstrap, so the node dials the
    # release's own bootstrap peers (the production canonicals). Only the
    # field peer sets it, and only when asked to.
    production_mesh: bool = False
    # `wrap`: a command the node is started UNDER (its arguments come first).
    # For a diagnostic that must be the node's parent, such as a debugger
    # used as a sampling profiler where perf is not allowed. The mesh sets it
    # on canonicals from `CIRIS_HARNESS_SEAT_WRAP`.
    wrap: List[str] = field(default_factory=list)
    door: Any = None          # the loopback door to a LAN-bound read API (`url`)
    proc: Optional[subprocess.Popen] = None
    token: str = ""
    person: str = ""          # the owner's fed-ID key id (GET /v1/auth/me, after "root:")
    node_key_id: str = ""     # GET /v1/federation/node-code key_id
    binaries_run: List[str] = field(default_factory=list)
    _log_mark: int = 0

    @property
    def url(self) -> str:
        """Where this node's read API is reached FROM LOOPBACK.

        The read API binds beside the mesh, on the listen host and the next
        port, and its first-run and console routes trust only a caller whose
        address is loopback. A node on loopback, or a `hidden` one (every
        address), is reached directly. A node bound to a LAN address is
        reached through `door`: a forwarder on loopback whose connection to
        the node also LEAVES from loopback, which is what a console on the
        same machine is."""
        if self.hidden or self.host.startswith("127."):
            return f"http://127.0.0.1:{self.port + 1}"
        return f"http://127.0.0.1:{self.open_door().port}"

    def open_door(self) -> Any:
        if self.door is None:
            from .flap import LinkProxy
            for q in range(PORT_HI, PORT_LO, -1):
                try:
                    self.door = LinkProxy((self.host, self.port + 1), q, source="127.0.0.1")
                    break
                except OSError:
                    continue
            else:
                raise MeshError(f"{self.name}: no free loopback port for the read-API door")
        return self.door

    @property
    def transport(self) -> str:
        return f"{self.host}:{self.port}"

    @property
    def token_path(self) -> Path:
        """Where this node's owner session token is kept when it is kept at
        all: beside its log, mode 600, outside every record the run writes."""
        return self.log_path.parent / "token"

    def write_token(self) -> None:
        if not self.token:
            return
        p = self.token_path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.touch(mode=0o600, exist_ok=True)
        p.chmod(0o600)
        p.write_text(self.token, encoding="utf-8")

    def read_token(self) -> str:
        try:
            return self.token_path.read_text(encoding="utf-8").strip()
        except OSError:
            return ""

    # -- process --

    @property
    def listen(self) -> str:
        return f"0.0.0.0:{self.port}" if self.hidden else self.transport

    def command(self) -> List[str]:
        boot = ",".join(self.dial) if self.dial else "none"
        if self.fold:
            return [self.fold_python or sys.executable, "-I", str(HARNESS / "fold_node.py"),
                    "--home", str(self.home), "--listen", self.listen, "--bootstrap", boot]
        cmd = self.wrap + [str(self.binary), "--home", str(self.home), "--listen", self.listen]
        return cmd if self.production_mesh else cmd + ["--bootstrap", boot]

    def start(self, health_timeout: float = 240.0) -> float:
        """Start and wait for /health. Returns the seconds it took."""
        self.home.mkdir(parents=True, exist_ok=True)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        if not port_pair_free(self.port, self.host):
            raise MeshError(f"{self.name}: port {self.port} or {self.port + 1} is taken before boot")
        try:
            self._log_mark = self.log_path.stat().st_size
        except FileNotFoundError:
            self._log_mark = 0
        log = open(self.log_path, "ab")
        log.write(f"\n=== harness: start {' '.join(self.command())}\n".encode())
        log.flush()
        self.proc = subprocess.Popen(self.command(), stdout=log, stderr=subprocess.STDOUT,
                                     env={**os.environ, **self.env}, cwd=str(REPO),
                                     start_new_session=True)
        self.binaries_run.append("fold" if self.fold else str(self.binary))
        (self.log_path.parent / "pid").write_text(str(self.proc.pid))
        t0 = time.monotonic()

        def healthy() -> bool:
            if self.proc and self.proc.poll() is not None:
                raise MeshError(f"{self.name} exited {self.proc.returncode} during boot; "
                                f"tail of {self.log_path}:\n{self.log_tail(40)}")
            return http("GET", f"{self.url}/health", timeout=3)[0] == 200

        wait_for(f"{self.name} /health", healthy, health_timeout, every=1.0)
        self.check_mesh_up()
        return round(time.monotonic() - t0, 1)

    def check_mesh_up(self, settle: float = 20.0) -> None:
        """A 0.6 node whose mesh port was taken still answers /health. Read
        the log since this start for the host-side failure, and the metrics
        route for `mesh_started`, and fail by name on either."""
        deadline = time.monotonic() + settle
        while True:
            taken = self.grep(MESH_PORT_TAKEN, since_start=True)
            if taken:
                raise MeshError(f"{self.name}: the node runs with NO mesh — {taken[-1][-300:]}")
            st, body = http("GET", f"{self.url}/v1/federation/metrics", timeout=5)
            started = ((body or {}).get("data") or {}).get("mesh_started") if st == 200 else None
            if started is True:
                return
            if time.monotonic() > deadline:
                raise MeshError(f"{self.name}: mesh_started={started!r} after {settle:.0f}s "
                                f"(GET /v1/federation/metrics {st}); tail:\n{self.log_tail(20)}")
            time.sleep(1)

    def stop(self, timeout: float = 30.0) -> Optional[int]:
        """SIGTERM this node's own process group; SIGKILL after `timeout`."""
        code = None
        if self.proc and self.proc.poll() is None:
            try:
                os.killpg(self.proc.pid, signal.SIGTERM)
                code = self.proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                os.killpg(self.proc.pid, signal.SIGKILL)
                code = self.proc.wait(timeout=10)
            except ProcessLookupError:
                pass
        elif self.proc:
            code = self.proc.returncode
        self.proc = None
        (self.log_path.parent / "pid").unlink(missing_ok=True)
        # The node's ports come back before the next start.
        try:
            wait_for(f"{self.name} ports to free", lambda: port_pair_free(self.port, self.host), 30, every=0.5)
        except MeshError:
            pass
        return code

    def kill(self) -> Optional[int]:
        """SIGKILL this node's process group with no warning (a phone's
        low-memory kill): nothing is flushed, no stop runs."""
        code = None
        if self.proc and self.proc.poll() is None:
            try:
                os.killpg(self.proc.pid, signal.SIGKILL)
                code = self.proc.wait(timeout=10)
            except ProcessLookupError:
                pass
        self.proc = None
        (self.log_path.parent / "pid").unlink(missing_ok=True)
        try:
            wait_for(f"{self.name} ports to free", lambda: port_pair_free(self.port, self.host), 30, every=0.5)
        except MeshError:
            pass
        return code

    def log_tail(self, n: int = 60) -> str:
        try:
            lines = self.log_path.read_text(errors="replace").splitlines()
        except FileNotFoundError:
            return ""
        return "\n".join(_strip_ansi(line) for line in lines[-n:])

    def grep(self, pattern: str, since_start: bool = False) -> List[str]:
        rx = re.compile(pattern)
        try:
            with open(self.log_path, "rb") as f:
                if since_start:
                    f.seek(self._log_mark)
                text = f.read().decode(errors="replace")
        except FileNotFoundError:
            return []
        return [_strip_ansi(line) for line in text.splitlines() if rx.search(_strip_ansi(line))]

    # -- HTTP --

    def api(self, method: str, path: str, body: Any = None, token: Optional[str] = "", **kw: Any) -> Tuple[int, Any]:
        tok = self.token if token == "" else token
        return http(method, self.url + path, tok, body, **kw)

    def must(self, method: str, path: str, body: Any = None, ok: Tuple[int, ...] = (200, 201),
             **kw: Any) -> Any:
        status, got = self.api(method, path, body, **kw)
        if status not in ok:
            raise MeshError(f"{self.name}: {method} {path} answered {status}: {str(got)[:500]}")
        return got

    # -- identity --

    def node_code(self) -> Dict[str, Any]:
        got = self.must("GET", "/v1/federation/node-code", token=None)
        self.node_key_id = got.get("key_id") or self.node_key_id
        return got

    def identity(self) -> Dict[str, Any]:
        """What names this node: its node key (node-code) and the mesh
        signer (federation identity, loopback)."""
        st, body = self.api("GET", "/v1/federation/identity", token=None)
        signer = ((body or {}).get("data") or {}).get("signer_key_id") if st == 200 else None
        return {"node_key_id": self.node_code().get("key_id"), "signer_key_id": signer}

    def setup_status(self) -> Dict[str, Any]:
        st, body = self.api("GET", "/v1/setup/status", token=None)
        return (body or {}).get("data") or {} if st == 200 else {"status": st, "body": str(body)[:200]}

    def claim(self) -> Dict[str, Any]:
        """Mint an owner identity in this home and claim the node over the
        console claim (CLI), as 0.6 does it."""
        code = self.node_code()["code"]
        pin_file = wait_for(f"{self.name} claim_pin_file", lambda: self.setup_status().get("claim_pin_file"), 90)
        if not (self.home / "identity" / "user" / "active_user_alias").exists():
            got = subprocess.run([str(self.binary), "identity", "create", "--backend", "software",
                                  "--home", str(self.home)], capture_output=True, text=True, timeout=180)
            if got.returncode != 0:
                raise MeshError(f"{self.name}: identity create exited {got.returncode}: "
                                f"{(got.stderr or got.stdout)[-800:]}")
        out = subprocess.run([str(self.binary), "claim", "--home", str(self.home), "--node-code", code,
                              "--claim-pin-file", pin_file, "--target-url", self.url],
                             capture_output=True, text=True, timeout=180)
        blob = out.stdout[out.stdout.find("{"):] if "{" in out.stdout else ""
        try:
            got = json.loads(blob)
        except Exception:  # noqa: BLE001
            raise MeshError(f"{self.name}: claim printed no JSON (exit {out.returncode}): "
                            f"{(out.stderr or out.stdout)[-800:]}")
        self.token = got.get("access_token") or ""
        if not self.token:
            raise MeshError(f"{self.name}: claim returned no access_token: {str(got)[:400]}")
        self.person = self.whoami()
        return got

    def whoami(self) -> str:
        me = self.must("GET", "/v1/auth/me")
        user = str(me.get("username") or (me.get("data") or {}).get("username") or "")
        return user.split(":", 1)[1] if user.startswith("root:") else user

    def login(self) -> str:
        """A fresh owner session after a restart (`ciris-server login`)."""
        out = subprocess.run([str(self.binary), "login", "--home", str(self.home), "--target-url", self.url],
                             capture_output=True, text=True, timeout=120)
        blob = out.stdout[out.stdout.find("{"):] if "{" in out.stdout else ""
        try:
            self.token = json.loads(blob)["access_token"]
        except Exception:  # noqa: BLE001
            raise MeshError(f"{self.name}: login failed (exit {out.returncode}): {(out.stderr or out.stdout)[-600:]}")
        return self.token

    # -- chat --

    def device_rows(self) -> Any:
        got = self.must("GET", "/v1/self/device-rows")
        d = got.get("data", got) if isinstance(got, dict) else got
        return d.get("rows_hex") if isinstance(d, dict) else d

    def messages(self, room: str) -> List[Dict[str, Any]]:
        st, body = self.api("GET", f"/v1/chat/{room}/messages")
        if st != 200 or not isinstance(body, dict):
            return []
        return body.get("messages") or []

    def say(self, room: str, text: str, seating_wait: float = 60.0) -> Tuple[int, Any]:
        """Post a message. 409 `community.seating` (Retry-After) means "ask
        again" (CIRISServer#960): held and retried, as a client does."""
        deadline = time.monotonic() + seating_wait
        while True:
            st, body = self.api("POST", f"/v1/chat/{room}/messages", {"body": text})
            seating = st == 409 and isinstance(body, dict) and body.get("reason_id") == "community.seating"
            if not seating or time.monotonic() >= deadline:
                return st, body
            time.sleep(2)


# ── a minimal WebSocket reader (stdlib), for a call's frames socket ─────────


class WebSocket:
    """Enough RFC 6455 for the call socket: the upgrade with the owner's
    bearer, masked client frames, and reading text and binary frames."""

    def __init__(self, url: str, path: str, token: str, timeout: float = 10.0) -> None:
        host, port = url.split("://", 1)[1].split(":")
        self.sock = socket.create_connection((host, int(port)), timeout=timeout)
        key = base64.b64encode(os.urandom(16)).decode()
        req = (f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nUpgrade: websocket\r\n"
               f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
               f"Authorization: Bearer {token}\r\n\r\n")
        self.sock.sendall(req.encode())
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = self.sock.recv(4096)
            if not chunk:
                break
            head += chunk
        line = head.split(b"\r\n", 1)[0].decode(errors="replace")
        if " 101 " not in line:
            rest = head.split(b"\r\n\r\n", 1)[-1][:300]
            raise MeshError(f"websocket {path}: {line} {rest!r}")
        self.buf = head.split(b"\r\n\r\n", 1)[1]

    def _read(self, n: int) -> bytes:
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise EOFError("socket closed")
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def recv(self, timeout: float) -> Optional[Tuple[int, bytes]]:
        """(opcode, payload) of the next data frame, or None on timeout."""
        self.sock.settimeout(timeout)
        try:
            while True:
                b0, b1 = self._read(2)
                op, ln = b0 & 0x0F, b1 & 0x7F
                if ln == 126:
                    ln = struct.unpack(">H", self._read(2))[0]
                elif ln == 127:
                    ln = struct.unpack(">Q", self._read(8))[0]
                mask = self._read(4) if b1 & 0x80 else b""
                data = self._read(ln)
                if mask:
                    data = bytes(c ^ mask[i % 4] for i, c in enumerate(data))
                if op == 0x9:  # ping
                    self.send(0xA, data)
                    continue
                if op == 0x8:
                    raise EOFError("close frame")
                if op in (0x1, 0x2):
                    return op, data
        except (socket.timeout, TimeoutError):
            return None

    def send(self, op: int, data: bytes) -> None:
        mask = os.urandom(4)
        n = len(data)
        head = bytes([0x80 | op])
        if n < 126:
            head += bytes([0x80 | n])
        elif n < 65536:
            head += bytes([0x80 | 126]) + struct.pack(">H", n)
        else:
            head += bytes([0x80 | 127]) + struct.pack(">Q", n)
        self.sock.sendall(head + mask + bytes(c ^ mask[i % 4] for i, c in enumerate(data)))

    def close(self) -> None:
        try:
            self.send(0x8, b"")
        except Exception:  # noqa: BLE001
            pass
        self.sock.close()


# ── the mesh ────────────────────────────────────────────────────────────────


class Mesh:
    """The nodes of one topology. `with Mesh(binary, work) as m:` stops every
    node it started on exit unless `keep`."""

    def __init__(self, binary: Path, work: Path, keep: bool = False,
                 rust_log: str = "info", fold_python: str = "") -> None:
        self.binary = Path(binary).resolve()
        if not self.binary.is_file():
            raise MeshError(f"no binary at {self.binary}")
        self.work = Path(work).resolve()
        self.keep = keep
        self.rust_log = rust_log
        self.fold_python = fold_python
        self.nodes: Dict[str, Node] = {}
        self.proxies: Dict[str, List[Any]] = {}
        # `wired` nodes: every link they dial runs through a wire.WireLink
        # (`wires[<dialer>]`), all logged to one `wire_log` (<work>/wire.jsonl).
        self.wires: Dict[str, List[Any]] = {}
        self.wire_log: Any = None
        self.wire_switch: Any = None
        self._next_port = PORT_LO

    def _port(self) -> int:
        p = self._next_port
        while p + 1 <= PORT_HI:
            if p not in {n.port for n in self.nodes.values()} and port_pair_free(p):
                self._next_port = p + 2
                return p
            p += 2
        raise MeshError(f"no free port pair in {PORT_LO}–{PORT_HI}")

    def _proxy_port(self) -> int:
        """A free port for a link proxy, taken from the top of the range."""
        taken = {px.port for ps in self.proxies.values() for px in ps} | self._wire_ports()
        p = PORT_HI
        while p > PORT_LO:
            if p not in taken and port_pair_free(p - 1):
                return p
            p -= 2
        raise MeshError("no free port for a link proxy")

    def _wire_ports(self) -> set:
        return {q for ws in self.wires.values() for w in ws for q in (w.port, w.port + 1)}

    def _wire_port(self) -> int:
        """A free port pair (q, q + 1) for a wire, from the top of the range:
        TCP on q, and UDP on q and q + 1 (a facilitator's two ports)."""
        taken = {px.port for ps in self.proxies.values() for px in ps} | self._wire_ports()
        q = PORT_HI - 1
        while q > PORT_LO:
            if q not in taken and q + 1 not in taken and port_pair_free(q):
                return q
            q -= 2
        raise MeshError("no free port pair for a wire")

    def wire(self, name: str, dst: str, addr: str) -> Any:
        """A WireLink from node `name` to `addr` (node `dst`), logged to the
        mesh's wire.jsonl."""
        from .wire import UdpSwitch, WireLink, WireLog
        if self.wire_log is None:
            self.wire_log = WireLog(self.work / "wire.jsonl")
            self.wire_switch = UdpSwitch()
        host, _, port = addr.rpartition(":")
        w = WireLink(f"{name}>{dst}", name, dst, (host, int(port)), self._wire_port(), log=self.wire_log,
                     udp=True, switch=self.wire_switch)
        self.wires.setdefault(name, []).append(w)
        return w

    @property
    def canonicals(self) -> List[Node]:
        return [n for n in self.nodes.values() if n.canonical]

    @property
    def people(self) -> List[Node]:
        return [n for n in self.nodes.values() if not n.canonical]

    def add(self, name: str, canonical: bool = False, dial: Optional[List[str]] = None,
            fold: bool = False, start: bool = True, hidden: bool = False, droppable: bool = False,
            wired: bool = False) -> Node:
        """A node. A canonical dials only `dial` (other canonicals); every
        other node dials every canonical, then `dial`. `droppable`: every
        address it dials is reached through a `LinkProxy` the harness can cut
        (`self.proxies[name]`). `wired`: every address it dials is reached
        through a `wire.WireLink` that logs and can impair the link
        (`self.wires[name]`); a wire can also cut it (`drop`)."""
        upstream = [] if canonical else [c.transport for c in self.canonicals]
        extra = [self.nodes[d].transport for d in (dial or [])]
        if wired:
            by_addr = {x.transport: x.name for x in self.nodes.values()}
            via = [self.wire(name, by_addr.get(addr, addr), addr).address
                   for addr in dict.fromkeys(upstream + extra)]
            upstream, extra = via, []
        elif droppable:
            from .flap import LinkProxy
            via = []
            for addr in dict.fromkeys(upstream + extra):
                host, _, port = addr.rpartition(":")
                px = LinkProxy((host, int(port)), self._proxy_port())
                self.proxies.setdefault(name, []).append(px)
                via.append(px.address)
            upstream, extra = via, []
        n = Node(name=name, binary=self.binary, home=self.work / name / "home", port=self._port(),
                 log_path=self.work / name / "node.log", canonical=canonical,
                 dial=list(dict.fromkeys(upstream + extra)), env={"RUST_LOG": self.rust_log},
                 fold=fold, fold_python=self.fold_python, hidden=hidden,
                 wrap=shlex.split(os.environ.get("CIRIS_HARNESS_SEAT_WRAP", "")) if canonical and not fold else [])
        self.nodes[name] = n  # before start, so a failed boot is still torn down
        if start:
            n.start()
        return n

    def stop(self) -> None:
        for n in reversed(list(self.nodes.values())):
            n.stop()
        for ps in self.proxies.values():
            for px in ps:
                px.close()
        for ws in self.wires.values():
            for w in ws:
                w.close()
        if self.wire_log is not None:
            self.wire_log.close()

    @staticmethod
    def down(work: Path) -> List[str]:
        """Stop every node a kept mesh left running under `work` (by pidfile)."""
        stopped = []
        for pidfile in Path(work).glob("*/pid"):
            try:
                pid = int(pidfile.read_text().strip())
                os.killpg(pid, signal.SIGTERM)
                stopped.append(f"{pidfile.parent.name}:{pid}")
            except (ValueError, ProcessLookupError, PermissionError):
                pass
            pidfile.unlink(missing_ok=True)
        return stopped

    def state(self) -> Dict[str, Any]:
        """What the run's record says of each node. Never a session token
        (CIRISServer#977: `report.json` is uploaded as an artifact): a node
        left running keeps its token in `token_file` (`write_tokens`)."""
        return {n: {"url": x.url, "transport": x.transport, "canonical": x.canonical, "dial": x.dial,
                    "token_file": str(x.token_path), "person": x.person, "node_key_id": x.node_key_id,
                    "binaries_run": x.binaries_run, "home": str(x.home), "log": str(x.log_path)}
                for n, x in self.nodes.items()}

    def write_tokens(self) -> None:
        """For nodes left running (`--keep`): each owner's session token in a
        file only this user reads."""
        for x in self.nodes.values():
            x.write_token()

    def __enter__(self) -> "Mesh":
        if self.work.exists() and not self.keep:
            shutil.rmtree(self.work, ignore_errors=True)
        self.work.mkdir(parents=True, exist_ok=True)
        return self

    def __exit__(self, *exc: Any) -> None:
        if not self.keep:
            self.stop()
