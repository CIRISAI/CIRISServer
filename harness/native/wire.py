"""The wire between harness nodes: a user-space forwarder that every
inter-node link passes through, which logs what a passive observer of the
link would see and can impair the link.

No root is needed (no packet capture, no network namespace, no netem): a
`WireLink` listens on a loopback port, the node dials that port instead of
its peer, and the link forwards each byte while it writes a record of it.

    log = WireLog(work / "wire.jsonl")
    w = WireLink("bob>canonical", "bob", "canonical", ("127.0.0.1", 4600), port=4790, log=log)
    # bob is started with --bootstrap w.address
    w.impair(rate_kbit=250, delay_ms=100)        # bob's uplink and downlink
    w.impair(loss=0.02, loss_burst=4, direction="fwd")
    w.clear()
    w.drop(hold=20)                               # as flap.LinkProxy.drop
    w.close(); log.close()

`Mesh.add(..., wired=True)` puts every address a node dials behind a
`WireLink` named "<dialer>><listener>"; `mesh.wires[<dialer>]` lists them.

THE LOG. One JSON object per line in `<work>/wire.jsonl`:

    {"t": time.time(), "m": time.monotonic(), "link": "bob>canonical", "src": "bob",
     "dst": "canonical", "dir": "fwd"|"rev", "proto": "tcp"|"udp", "side": "in"|"out",
     "ev": "data"|"open"|"close"|"drop"|"lost", "n": <bytes>, "c": <connection id>}

`dir` is "fwd" for bytes from the dialer (`src`) to the listener (`dst`),
"rev" for the other way. `side: "in"` is the moment bytes reached the
forwarder (what an observer beside the sender sees); `side: "out"` is when
they left it, after impairment (what an observer beside the receiver sees).
`n` is on data and lost records. `c` numbers the link's TCP connections (and,
for UDP, the client mapping) so one connection's bytes can be summed. A lost
record also carries `why`: "loss" (the loss model), "queue" (UDP datagram
over the bounded queue) or "hold" (UDP datagram while the link is dropped).
UDP records carry `port`: 0 for the link's port, 1 for port + 1. Records are
written by one writer thread from a queue, so logging never blocks
forwarding; the file is flushed every half second and on `close`.

IMPAIRMENT, per direction (`direction` "fwd", "rev" or "both"):

  * Rate cap (`rate_kbit`, 1 kbit = 1000 bit). A token bucket with no burst
    allowance: each piece of n bytes takes n*8/rate seconds of the
    direction's capacity, which every TCP connection and UDP datagram of the
    link shares. The queue in front of it is bounded (`queue_ms` of the
    rate, at least 8 KiB): for UDP a datagram that would exceed it is
    dropped (`lost`, why "queue"); for TCP the forwarder stops reading the
    connection until the backlog drains, so the sender's TCP flow control
    pushes back as it would behind a slow link.
  * Delay and jitter (`delay_ms`, `jitter_ms`). Each piece leaves at
    (end of its serialization) + delay + a jitter draw uniform in
    [-jitter, +jitter] (never below zero), and never before the piece ahead
    of it on the same connection (TCP) or the same direction (UDP): delay
    and jitter never reorder. A reordering model is not offered.
  * Loss (`loss` in [0, 1], `loss_burst` = mean burst length in packets).
    `loss_burst` 1.0 is independent (Bernoulli) loss; above 1.0 it is a
    Gilbert-Elliott chain whose bad state loses every packet, with mean
    sojourn `loss_burst` packets and stationary loss rate `loss`.
    UDP: a lost datagram is not delivered.
    TCP: a byte stream cannot lose bytes, so a lost packet is modelled as
    the retransmission it causes. When impaired, a chunk read from the
    connection is cut into 1448-byte packets; when the loss model loses a
    packet, that packet and everything after it on the connection wait one
    retransmission timeout, max(200 ms, 2 * delay + 4 * jitter) (the Linux
    floor and a round trip), and the packet is charged to the rate bucket
    twice (sent, then resent). A burst stalls once: the packets after the
    first in one bad run add their bytes to the bucket but no second
    timeout (selective acknowledgement recovers one window per timeout).
    A `lost` record with `n` is written at the moment of the loss; the bytes
    still appear once as an `out` data record when they leave.

WHAT AN ANALYSIS MAY CONCLUDE. A TCP forwarder sees what `recv()` returns,
not wire segments: a record's `n` is a read's size, set by when the
forwarder thread woke and how much the kernel had queued, so one record may
hold several of the node's writes or part of one. Sound: bytes per link and
direction over a time window, timing of activity (when a link carried
something, bursts, idle gaps of more than a few milliseconds), connection
opens and closes, and which pairs of nodes talk. Not sound: the size of an
individual packet or record, or counting messages by counting records,
unless the node's writes are shown to land one per record (the
`chunk_report` helper measures that from a log; a shaped link, which writes
one 1400-byte cell per write, is the case to check). When the link is
impaired, `out` records are 1448-byte pieces made by the forwarder and say
nothing of the node's writes. Under TCP backpressure (`rate_kbit`), `in`
is when the forwarder read the bytes; the bytes may have waited before that
in the kernel's socket buffers, so `in` can trail the node's write.

UDP. A node binds UDP on its listen port P and on P + 1: the direct-link
facilitator a transport node serves (a STUN-like echo of the address a probe
came from). A node that proposes a direct link probes its facilitator, which
is its first bootstrap peer's address and that port + 1, from a session
socket on a random port; the peers then swap candidates over their existing
link and punch. A wired node's first bootstrap address is a wire, so the wire
forwards UDP on its port and port + 1 as well: each client socket gets a
mapping socket of its own (full cone: anyone may send to it), the facilitator
sees and reports the mapping, and a datagram a peer punches to that mapping
is re-sent from the peer's own mapping (`UdpSwitch`), so each side sees the
address it learned for the other, as behind two NATs. A punched datagram is
logged as link "<sender>><receiver>" with "path": "punched", and is impaired
by the sender's link (fwd) and then the receiver's link (rev). Edge's other
candidates are host candidates: the address its route toward the
facilitator leaves from (loopback here, which edge leaves out) and a global
IPv6 address (this host has none). So in a wired mesh on one host the only
address a peer can punch is a mapping, and the direct path crosses the
wires. On a host WITH a global IPv6 address that candidate would be punched
directly and bypass the wires: run the wired nodes there with
CIRIS_DIRECT_LINK_FACILITATOR=off (no direct links), or edge would need a
setting that leaves host candidates out. A mapping belongs to one link: a
node with several wires shows a different mapping through each (only the
first bootstrap peer is a facilitator, so this does not arise in the
harness topologies).

FULL INTERPOSITION. Every node `hidden` (it publishes no dial hint, so no
node dials it by a hint from a code or a route row) and every node `wired`
(each address it dials is a wire). A canonical dials no one and needs no
wire of its own: the people's wires reach it. A node that is wired but not
hidden is dialled directly by its contacts at its hint and the link bypasses
the wires (measured: `wire_view` on such a topology reports the socket).

`interposition(mesh)` checks that no node-to-node TCP byte bypasses the
wires: every established socket a node process holds is matched to a wire
connection, and the kernel's byte counters for that socket (`ss -tinp`) are
compared with the wire's own counters for it. UDP sockets carry no
per-socket byte counters in the kernel, so for UDP it checks that every
node UDP socket other than its facilitator ports is one the wires map.

A wired mesh cannot be kept (`--keep`): its wires live in the harness
process and end with it.
"""
from __future__ import annotations

import json
import queue
import random
import re
import socket
import subprocess
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple

MSS = 1448          # the piece an impaired TCP stream is cut into
RTO_FLOOR = 0.200   # Linux's minimum retransmission timeout


# ── the log ─────────────────────────────────────────────────────────────────


class WireLog:
    """One JSON-lines file, written by one thread from a queue."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._q: "queue.SimpleQueue[Optional[Dict[str, Any]]]" = queue.SimpleQueue()
        self._f = open(self.path, "a", encoding="utf-8")
        self._closed = False
        self._flushed = threading.Event()
        self._thread = threading.Thread(target=self._run, name="wire-log", daemon=True)
        self._thread.start()

    def emit(self, rec: Dict[str, Any]) -> None:
        if not self._closed:
            self._q.put(rec)

    def _run(self) -> None:
        last = time.monotonic()
        while True:
            try:
                rec = self._q.get(timeout=0.5)
            except queue.Empty:
                rec = {}
            if rec is None:
                break
            if rec.get("_flush"):
                self._f.flush()
                rec["_flush"].set()
            elif rec:
                self._f.write(json.dumps(rec, separators=(",", ":")) + "\n")
            if time.monotonic() - last > 0.5:
                self._f.flush()
                last = time.monotonic()
        self._f.flush()
        self._f.close()

    def flush(self, timeout: float = 5.0) -> None:
        """Wait until every record emitted so far is on disk."""
        if self._closed:
            return
        ev = threading.Event()
        self._q.put({"_flush": ev})
        ev.wait(timeout)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._q.put(None)
        self._thread.join(timeout=10)


def read_log(path: Path) -> List[Dict[str, Any]]:
    out = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    out.append(json.loads(line))
                except ValueError:
                    pass
    return out


# ── impairment ──────────────────────────────────────────────────────────────


class _Shaper:
    """One direction of one link: its impairment and its rate bucket."""

    def __init__(self, seed: Optional[int] = None) -> None:
        self.lock = threading.Lock()
        self.rng = random.Random(seed)
        self.rate = 0.0           # bytes per second; 0 = no cap
        self.delay = 0.0
        self.jitter = 0.0
        self.loss = 0.0
        self.burst = 1.0
        self.queue_bytes = 0
        self.free_at = 0.0        # when the bucket can start the next piece
        self.bad = False          # Gilbert-Elliott state

    def set(self, rate_kbit: Optional[float], delay_ms: float, jitter_ms: float, loss: float,
            loss_burst: float, queue_ms: float) -> None:
        if not 0.0 <= loss <= 1.0:
            raise ValueError(f"loss must be in [0, 1], got {loss}")
        if loss_burst < 1.0:
            raise ValueError(f"loss_burst is a mean burst length in packets (>= 1), got {loss_burst}")
        with self.lock:
            self.rate = float(rate_kbit) * 1000 / 8 if rate_kbit else 0.0
            self.delay, self.jitter = max(0.0, delay_ms) / 1000, max(0.0, jitter_ms) / 1000
            self.loss, self.burst = float(loss), float(loss_burst)
            self.queue_bytes = max(8192, int(self.rate * queue_ms / 1000)) if self.rate else 0
            self.bad = False

    @property
    def active(self) -> bool:
        return bool(self.rate or self.delay or self.jitter or self.loss)

    def rto(self) -> float:
        return max(RTO_FLOOR, 2 * self.delay + 4 * self.jitter)

    def _lost(self) -> bool:
        """Draw the loss model for one packet. Caller holds the lock."""
        if self.loss <= 0:
            return False
        if self.loss >= 1:
            return True
        if self.burst <= 1.0:
            return self.rng.random() < self.loss
        # Leave the bad state with p = 1/burst; enter it with the p that makes
        # the stationary share of bad packets equal to `loss`.
        p_bg = 1.0 / self.burst
        p_gb = min(1.0, self.loss * p_bg / (1.0 - self.loss))
        if self.bad:
            self.bad = self.rng.random() >= p_bg
        else:
            self.bad = self.rng.random() < p_gb
        return self.bad

    def backlog(self, now: float) -> int:
        """Bytes waiting for the bucket (0 when there is no cap)."""
        with self.lock:
            return int(max(0.0, self.free_at - now) * self.rate) if self.rate else 0

    def schedule(self, n: int, now: float, tcp: bool, was_bad: List[bool]) -> Tuple[Optional[float], bool]:
        """(time the piece leaves, lost). For UDP a lost or over-queue piece
        gets None (not delivered). For TCP a lost piece is delayed by the
        retransmission stall and charged twice. `was_bad` carries the
        connection's last loss state, so one burst stalls once."""
        with self.lock:
            lost = self._lost()
            if not tcp and self.rate and self.queue_bytes and \
                    (max(0.0, self.free_at - now) * self.rate + n) > self.queue_bytes:
                return None, False
            if lost and not tcp:
                return None, True
            ser = n / self.rate if self.rate else 0.0
            start = max(now, self.free_at)
            done = start + ser
            stall = 0.0
            if lost:
                done += ser              # the resend takes the bucket again
                if not was_bad[0]:
                    stall = self.rto()
            was_bad[0] = lost
            if self.rate:
                self.free_at = done
            j = self.rng.uniform(-self.jitter, self.jitter) if self.jitter else 0.0
            return done + stall + max(0.0, self.delay + j), lost


class _Pipe:
    """One FIFO of pieces for one connection direction (TCP) or one link
    direction (UDP). A worker thread releases each piece at its time."""

    def __init__(self, name: str) -> None:
        self.cv = threading.Condition()
        self.items: Deque[Tuple[float, bytes, Callable[[bytes], None], Dict[str, Any]]] = deque()
        self.last = 0.0
        self.closed = False
        self.bytes = 0
        threading.Thread(target=self._run, name=name, daemon=True).start()

    def put(self, at: float, data: bytes, deliver: Callable[[bytes], None], rec: Dict[str, Any]) -> None:
        with self.cv:
            at = max(at, self.last)      # never reorder
            self.last = at
            self.items.append((at, data, deliver, rec))
            self.bytes += len(data)
            self.cv.notify()

    def release_now(self) -> None:
        """Every queued piece leaves now, still in order (impairment cleared)."""
        with self.cv:
            now = time.monotonic()
            self.items = deque((min(at, now), d, f, r) for at, d, f, r in self.items)
            self.last = min(self.last, now)
            self.cv.notify()

    def close(self) -> None:
        with self.cv:
            self.closed = True
            self.items.clear()
            self.cv.notify()

    def _run(self) -> None:
        while True:
            with self.cv:
                while not self.items and not self.closed:
                    self.cv.wait()
                if self.closed:
                    return
                at, data, deliver, rec = self.items[0]
                wait = at - time.monotonic()
                if wait > 0:
                    self.cv.wait(wait)
                    continue
                self.items.popleft()
                self.bytes -= len(data)
            try:
                deliver(data)
            except OSError:
                pass
            if rec is not None:
                rec["log"]({**rec["base"], "n": len(data)})


# ── one link ────────────────────────────────────────────────────────────────


def _shut(s: socket.socket) -> None:
    try:
        s.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    try:
        s.close()
    except OSError:
        pass


class _TcpConn:
    def __init__(self, cid: int, client: socket.socket, upstream: socket.socket) -> None:
        self.cid = cid
        self.client, self.upstream = client, upstream
        self.client_addr = client.getpeername()      # the dialing node's socket
        self.upstream_local = upstream.getsockname()  # what the listening node sees as its peer
        self.bytes = {"fwd_in": 0, "fwd_out": 0, "rev_in": 0, "rev_out": 0}
        self.pipes: List[_Pipe] = []
        self.closed = False


class WireLink:
    """A forwarder between a dialing node (`src`) and the address it would
    have dialed (`target`, the node `dst`). TCP on `port`; with `udp`, UDP on
    `port` and `port + 1` as well (a node's direct-link facilitator is its
    first bootstrap peer's port, and that port + 1)."""

    def __init__(self, name: str, src: str, dst: str, target: Tuple[str, int], port: int,
                 log: Optional[WireLog] = None, host: str = "127.0.0.1", udp: bool = False,
                 switch: Optional["UdpSwitch"] = None, seed: Optional[int] = None) -> None:
        self.name, self.src, self.dst = name, src, dst
        self.target = target
        self.host, self.port = host, port
        self.log = log
        self._lock = threading.Lock()
        self._conns: Dict[int, _TcpConn] = {}
        self._next_cid = 1
        self._refuse_until = 0.0
        self._closed = False
        self.drops = 0
        self.accepted = 0
        self.history: List[Dict[str, Any]] = []     # closed connections' counters
        self.shapers = {"fwd": _Shaper(seed), "rev": _Shaper(None if seed is None else seed + 1)}
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        # A small receive buffer, so backpressure under a rate cap reaches the
        # sender soon instead of after megabytes of loopback autotuning.
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
        self._srv.bind((host, port))
        self._srv.listen(64)
        threading.Thread(target=self._accept, name=f"wire-{name}", daemon=True).start()
        self.udp: Optional[_UdpFront] = None
        if udp:
            self.udp = _UdpFront(self, switch or UdpSwitch())

    @property
    def address(self) -> str:
        return f"{self.host}:{self.port}"

    def __repr__(self) -> str:
        return f"WireLink({self.name} {self.address} -> {self.target[0]}:{self.target[1]})"

    # -- log --

    def _rec(self, direction: str, proto: str, side: str, ev: str, **kw: Any) -> Dict[str, Any]:
        return {"link": self.name, "src": self.src, "dst": self.dst, "dir": direction, "proto": proto,
                "side": side, "ev": ev, **kw}

    def _emit(self, rec: Dict[str, Any]) -> None:
        if self.log is not None:
            self.log.emit({"t": time.time(), "m": time.monotonic(), **rec})

    # -- control --

    def impair(self, *, rate_kbit: Optional[float] = None, delay_ms: float = 0.0, jitter_ms: float = 0.0,
               loss: float = 0.0, loss_burst: float = 1.0, direction: str = "both",
               queue_ms: float = 500.0) -> None:
        """Set the impairment of one or both directions (replacing what was
        set there before). See the module docstring for the semantics."""
        for d in self._dirs(direction):
            self.shapers[d].set(rate_kbit, delay_ms, jitter_ms, loss, loss_burst, queue_ms)

    def clear(self) -> None:
        """No impairment either way; what is queued leaves now, in order."""
        for d in ("fwd", "rev"):
            self.shapers[d].set(None, 0, 0, 0, 1.0, 500.0)
            self.shapers[d].free_at = 0.0
        with self._lock:
            pipes = [p for c in self._conns.values() for p in c.pipes]
        if self.udp:
            pipes += list(self.udp.pipes.values())
        for p in pipes:
            p.release_now()

    @staticmethod
    def _dirs(direction: str) -> Tuple[str, ...]:
        if direction == "both":
            return ("fwd", "rev")
        if direction in ("fwd", "rev"):
            return (direction,)
        raise ValueError(f"direction must be fwd, rev or both, got {direction!r}")

    def drop(self, hold: float = 0.0) -> int:
        """Close every live connection now and refuse new ones (and drop
        UDP) for `hold` seconds. Returns how many TCP connections were cut."""
        with self._lock:
            self._refuse_until = time.monotonic() + hold
            cut = list(self._conns.values())
            self.drops += 1
        self._emit(self._rec("fwd", "tcp", "in", "drop", hold=hold, conns=len(cut)))
        for c in cut:
            self._end(c)
        if self.udp:
            self.udp.reset()
        return len(cut)

    def live(self) -> int:
        with self._lock:
            return len(self._conns)

    def connections(self) -> List[Dict[str, Any]]:
        """Each live TCP connection: its id, the two socket addresses the
        nodes hold, and its byte counters so far."""
        with self._lock:
            return [{"c": c.cid, "client": c.client_addr, "upstream_local": c.upstream_local,
                     "bytes": dict(c.bytes)} for c in self._conns.values()]

    def close(self) -> None:
        self._closed = True
        self.drop()
        try:
            self._srv.close()
        except OSError:
            pass
        if self.udp:
            self.udp.close()

    # -- TCP --

    def _accept(self) -> None:
        while not self._closed:
            try:
                c, _ = self._srv.accept()
            except OSError:
                return
            if time.monotonic() < self._refuse_until:
                _shut(c)
                continue
            try:
                u = socket.create_connection(self.target, timeout=5)
            except OSError:
                _shut(c)
                continue
            u.settimeout(None)
            for s in (c, u):
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            with self._lock:
                cid = self._next_cid
                self._next_cid += 1
                conn = _TcpConn(cid, c, u)
                self._conns[cid] = conn
                self.accepted += 1
            self._emit(self._rec("fwd", "tcp", "in", "open", c=cid))
            for d, a, b in (("fwd", c, u), ("rev", u, c)):
                pipe = _Pipe(f"wire-{self.name}-{cid}-{d}")
                conn.pipes.append(pipe)
                threading.Thread(target=self._pump, args=(conn, d, a, b, pipe), daemon=True).start()

    def _pump(self, conn: _TcpConn, d: str, src: socket.socket, dst: socket.socket, pipe: _Pipe) -> None:
        shaper = self.shapers[d]
        was_bad = [False]
        out_base = self._rec(d, "tcp", "out", "data", c=conn.cid)

        def deliver(data: bytes) -> None:
            dst.sendall(data)
            conn.bytes[f"{d}_out"] += len(data)

        rec = {"log": self._emit, "base": out_base}
        try:
            while True:
                # Backpressure: hold the read while the bucket's backlog is full.
                while shaper.rate and shaper.backlog(time.monotonic()) > shaper.queue_bytes and not conn.closed:
                    time.sleep(min(0.05, max(0.001, shaper.backlog(time.monotonic()) / shaper.rate / 4)))
                data = src.recv(65536)
                if not data:
                    break
                now = time.monotonic()
                conn.bytes[f"{d}_in"] += len(data)
                self._emit(self._rec(d, "tcp", "in", "data", n=len(data), c=conn.cid))
                if not shaper.active:
                    pipe.put(now, data, deliver, rec)
                    continue
                for i in range(0, len(data), MSS):
                    piece = data[i:i + MSS]
                    at, lost = shaper.schedule(len(piece), now, True, was_bad)
                    if lost:
                        self._emit(self._rec(d, "tcp", "in", "lost", n=len(piece), c=conn.cid, why="loss"))
                    pipe.put(at, piece, deliver, rec)
        except OSError:
            pass
        # Half-close: let what is queued leave, then end the connection.
        deadline = time.monotonic() + 30
        while pipe.items and not conn.closed and time.monotonic() < deadline:
            time.sleep(0.01)
        self._end(conn)

    def _end(self, conn: _TcpConn) -> None:
        with self._lock:
            if conn.closed:
                return
            conn.closed = True
            self._conns.pop(conn.cid, None)
            self.history.append({"c": conn.cid, "bytes": dict(conn.bytes)})
        for p in conn.pipes:
            p.close()
        _shut(conn.client)
        _shut(conn.upstream)
        self._emit(self._rec("fwd", "tcp", "in", "close", c=conn.cid))


# ── UDP ─────────────────────────────────────────────────────────────────────


class UdpSwitch:
    """Every UDP mapping of one mesh's wires, by the client socket it
    serves. A datagram that arrives at one node's mapping from ANOTHER
    node's client socket (a punched direct path) is re-sent from that other
    node's mapping, so the receiver sees the address its peer was observed
    at, as behind two full-cone NATs."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.by_client: Dict[Tuple[str, int], "_Mapping"] = {}


class _Mapping:
    """One client socket's mapped address on one link (full cone: anyone may
    send to it, and it forwards to the client)."""

    def __init__(self, front: "_UdpFront", client: Tuple[str, int], cid: int) -> None:
        self.front, self.client, self.cid = front, client, cid
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
        self.sock.bind((front.link.host, 0))
        self.addr = self.sock.getsockname()
        threading.Thread(target=self._run, name=f"wire-map-{self.addr[1]}", daemon=True).start()

    def _run(self) -> None:
        link = self.front.link
        while True:
            try:
                data, sender = self.sock.recvfrom(65535)
            except OSError:
                return
            # The listener's reply comes back through the front port it was sent to.
            for i, tgt in enumerate(self.front.targets):
                if sender == tgt:
                    self.front.send(link, "rev", i, self.cid, data,
                                    lambda d, i=i: self.front.socks[i].sendto(d, self.client))
                    break
            else:
                with self.front.switch.lock:
                    peer = self.front.switch.by_client.get(sender)
                if peer is not None:
                    # A punched path: from the peer's mapping to this client.
                    plink = peer.front.link
                    self.front.send_punched(plink, link, peer, self, data)
                else:
                    self.front.send(link, "rev", -1, self.cid, data,
                                    lambda d: self.sock.sendto(d, self.client))

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


class _UdpFront:
    """The UDP side of a WireLink: front sockets on port and port + 1, a
    mapping per client socket, one pipe per direction."""

    def __init__(self, link: WireLink, switch: UdpSwitch) -> None:
        self.link, self.switch = link, switch
        self.targets = [link.target, (link.target[0], link.target[1] + 1)]
        self.socks: List[socket.socket] = []
        for p in (link.port, link.port + 1):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
            s.bind((link.host, p))
            self.socks.append(s)
        self.maps: Dict[Tuple[str, int], _Mapping] = {}
        self.pipes = {d: _Pipe(f"wire-{link.name}-udp-{d}") for d in ("fwd", "rev")}
        self._next = 1
        self._lock = threading.Lock()
        for i, s in enumerate(self.socks):
            threading.Thread(target=self._run, args=(i, s), name=f"wire-{link.name}-udp{i}", daemon=True).start()

    def mapping(self, client: Tuple[str, int]) -> _Mapping:
        with self._lock:
            m = self.maps.get(client)
            if m is None:
                m = _Mapping(self, client, self._next)
                self._next += 1
                self.maps[client] = m
                with self.switch.lock:
                    self.switch.by_client[client] = m
            return m

    def _run(self, i: int, s: socket.socket) -> None:
        while True:
            try:
                data, client = s.recvfrom(65535)
            except OSError:
                return
            m = self.mapping(client)
            self.send(self.link, "fwd", i, m.cid, data, lambda d, i=i, m=m: m.sock.sendto(d, self.targets[i]))

    def send(self, link: WireLink, d: str, port: int, cid: int, data: bytes, deliver: Callable[[bytes], None]) -> None:
        now = time.monotonic()
        base = link._rec(d, "udp", "in", "data", n=len(data), c=cid, port=port)
        link._emit(base)
        if time.monotonic() < link._refuse_until:
            link._emit({**base, "ev": "lost", "why": "hold"})
            return
        sh = link.shapers[d]
        at, lost = sh.schedule(len(data), now, False, [False]) if sh.active else (now, False)
        if at is None:
            link._emit({**base, "ev": "lost", "why": "loss" if lost else "queue"})
            return
        out = {k: v for k, v in base.items() if k != "n"}
        self.pipes[d].put(at, data, deliver, {"log": link._emit, "base": {**out, "side": "out"}})

    def send_punched(self, slink: WireLink, rlink: WireLink, smap: _Mapping, rmap: _Mapping, data: bytes) -> None:
        """A datagram from node S's client socket to node R's mapping: the
        sender's uplink ("fwd" of its link), then the receiver's downlink
        ("rev" of its link), logged as link "S>R"."""
        name = f"{slink.src}>{rlink.src}"
        base = {"link": name, "src": slink.src, "dst": rlink.src, "dir": "fwd", "proto": "udp",
                "ev": "data", "n": len(data), "c": smap.cid, "path": "punched"}
        rlink._emit({**base, "side": "in"})
        now = time.monotonic()
        at = now
        for lk, d in ((slink, "fwd"), (rlink, "rev")):
            if now < lk._refuse_until:
                rlink._emit({**base, "side": "in", "ev": "lost", "why": "hold"})
                return
            sh = lk.shapers[d]
            if sh.active:
                got, lost = sh.schedule(len(data), at, False, [False])
                if got is None:
                    rlink._emit({**base, "side": "in", "ev": "lost", "why": "loss" if lost else "queue"})
                    return
                at = got
        out = {k: v for k, v in base.items() if k != "n"}
        self.pipes["rev"].put(at, data, lambda d: smap.sock.sendto(d, rmap.client),
                              {"log": rlink._emit, "base": {**out, "side": "out"}})

    def reset(self) -> None:
        for m in list(self.maps.values()):
            with self.switch.lock:
                self.switch.by_client.pop(m.client, None)
            m.close()
        self.maps.clear()

    def close(self) -> None:
        self.reset()
        for s in self.socks:
            try:
                s.close()
            except OSError:
                pass
        for p in self.pipes.values():
            p.close()


# ── analysis ────────────────────────────────────────────────────────────────


def throughput(records: List[Dict[str, Any]], link: str, direction: str, side: str = "out",
               t0: float = 0.0, t1: float = float("inf"), proto: str = "") -> Dict[str, Any]:
    """Bytes and rate of one link direction between monotonic t0 and t1:
    the span from the first to the last data record in the window."""
    rs = [r for r in records if r.get("link") == link and r.get("dir") == direction and r.get("side") == side
          and r.get("ev") == "data" and t0 <= r["m"] <= t1 and (not proto or r.get("proto") == proto)]
    if not rs:
        return {"bytes": 0, "secs": 0.0, "kbit_s": None, "records": 0}
    total = sum(r.get("n", 0) for r in rs)
    span = rs[-1]["m"] - rs[0]["m"]
    # The first record's bytes left at its start of the span: count the
    # bytes after it over the span, so one record does not inflate the rate.
    rate = (total - rs[0].get("n", 0)) * 8 / 1000 / span if span > 0 else None
    return {"bytes": total, "secs": round(span, 3), "kbit_s": round(rate, 1) if rate else None, "records": len(rs)}


def peak_rate(records: List[Dict[str, Any]], link: str, direction: str, window: float = 1.0,
              side: str = "out") -> Optional[float]:
    """The highest kbit/s over any `window`-second sliding window of one
    link direction's out data records."""
    rs = sorted((r["m"], r.get("n", 0)) for r in records if r.get("link") == link and r.get("dir") == direction
                and r.get("side") == side and r.get("ev") == "data")
    best, j, acc = 0, 0, 0
    for i, (m, n) in enumerate(rs):
        acc += n
        while rs[j][0] < m - window:
            acc -= rs[j][1]
            j += 1
        best = max(best, acc)
    return round(best * 8 / 1000 / window, 1) if rs else None


def node_bytes(records: List[Dict[str, Any]], node: str, way: str, t0: float = 0.0,
               t1: float = float("inf"), side: str = "") -> int:
    """A node's uplink ("up": bytes it sent) or downlink ("down": bytes it
    received) over every wire, TCP and punched UDP, in a monotonic window.
    Uplink is counted on the `in` side (as it left the node), downlink on
    the `out` side (as it reached the node), unless `side` says otherwise."""
    side = side or ("in" if way == "up" else "out")
    total = 0
    for r in records:
        if r.get("ev") != "data" or r.get("side") != side or not t0 <= r["m"] <= t1:
            continue
        sent_by = r["src"] if r["dir"] == "fwd" else r["dst"]
        got_by = r["dst"] if r["dir"] == "fwd" else r["src"]
        if (way == "up" and sent_by == node) or (way == "down" and got_by == node):
            total += r.get("n", 0)
    return total


def node_records(records: List[Dict[str, Any]], node: str, way: str, side: str) -> List[Dict[str, Any]]:
    """The data records of one node's uplink or downlink (see node_bytes),
    re-labelled as one link "<node>:up" / "<node>:down", direction fwd, so
    `throughput` and `peak_rate` read them."""
    out = []
    for r in records:
        if r.get("ev") != "data" or r.get("side") != side:
            continue
        sent_by = r["src"] if r["dir"] == "fwd" else r["dst"]
        got_by = r["dst"] if r["dir"] == "fwd" else r["src"]
        if (way == "up" and sent_by == node) or (way == "down" and got_by == node):
            out.append({**r, "link": f"{node}:{way}", "dir": "fwd"})
    return out


def per_link(records: List[Dict[str, Any]], t0: float = 0.0, t1: float = float("inf"),
             side: str = "in") -> Dict[str, Dict[str, int]]:
    """Data bytes per link and direction in a monotonic window."""
    out: Dict[str, Dict[str, int]] = {}
    for r in records:
        if r.get("ev") == "data" and r.get("side") == side and t0 <= r["m"] <= t1:
            d = out.setdefault(r["link"], {"fwd": 0, "rev": 0})
            d[r["dir"]] += r.get("n", 0)
    return out


def chunk_report(records: List[Dict[str, Any]], link: str = "", size: int = 0) -> Dict[str, Any]:
    """How the `in` data records of a log are sized: the most common sizes,
    and, given `size`, the share of records that are an exact multiple of it
    (one write per record when the multiple is 1)."""
    sizes: Dict[int, int] = {}
    for r in records:
        if r.get("ev") == "data" and r.get("side") == "in" and r.get("proto") == "tcp" and \
                (not link or r.get("link") == link):
            sizes[r["n"]] = sizes.get(r["n"], 0) + 1
    total = sum(sizes.values())
    rep: Dict[str, Any] = {"records": total, "top": sorted(sizes.items(), key=lambda kv: -kv[1])[:8]}
    if size and total:
        rep["exactly_one"] = round(sizes.get(size, 0) / total, 3)
        rep["multiple"] = round(sum(c for n, c in sizes.items() if n % size == 0) / total, 3)
    return rep


# ── interposition ───────────────────────────────────────────────────────────


_SS_ADDR = re.compile(r"^(?:\[?(.*?)\]?):(\d+)$")


def _addr(s: str) -> Tuple[str, int]:
    m = _SS_ADDR.match(s)
    if not m:
        return s, 0
    host = m.group(1)
    if host.startswith("::ffff:"):
        host = host[7:]
    return host, int(m.group(2))


def tcp_sockets(pids: Dict[int, str]) -> List[Dict[str, Any]]:
    """Every established TCP socket of the given processes (pid → node name),
    with the kernel's counters (`ss -tinpH`): bytes_received and
    bytes_acked (bytes the peer has acknowledged, so no retransmits)."""
    out = subprocess.run(["ss", "-tinpH", "state", "established"], capture_output=True, text=True,
                         timeout=10).stdout
    socks: List[Dict[str, Any]] = []
    cur: Optional[Dict[str, Any]] = None
    for line in out.splitlines():
        if not line.startswith((" ", "\t")):
            cur = None
            parts = line.split()
            m = re.search(r"pid=(\d+),", line)
            if m and int(m.group(1)) in pids and len(parts) >= 4:
                # state filter drops the State column: Recv-Q Send-Q Local Peer
                cur = {"node": pids[int(m.group(1))], "local": _addr(parts[2]), "peer": _addr(parts[3]),
                       "rx": 0, "tx": 0}
                socks.append(cur)
            continue
        if cur is not None:
            m1 = re.search(r"bytes_received:(\d+)", line)
            m2 = re.search(r"bytes_acked:(\d+)", line)
            cur["rx"] += int(m1.group(1)) if m1 else 0
            cur["tx"] += int(m2.group(1)) if m2 else 0
    return socks


def udp_sockets(pids: Dict[int, str]) -> List[Dict[str, Any]]:
    out = subprocess.run(["ss", "-uanpH"], capture_output=True, text=True, timeout=10).stdout
    got = []
    for line in out.splitlines():
        m = re.search(r"pid=(\d+),", line)
        parts = line.split()
        if m and int(m.group(1)) in pids and len(parts) >= 5:
            got.append({"node": pids[int(m.group(1))], "local": _addr(parts[3]), "peer": parts[4]})
    return got


def interposition(mesh: Any, slack: int = 4096) -> Dict[str, Any]:
    """Is every node-to-node TCP byte on a wire, right now?

    For each established TCP socket a node process holds: a socket on the
    node's own read-API port, or to another loopback port that is not a mesh
    or wire port, is the harness's HTTP (not node-to-node). Every other
    socket must be one end of a live wire connection: the dialer's socket
    to a wire's port (its peer is the wire's listening address) or the
    listener's socket from a wire (its peer is the wire's upstream socket).
    A mesh socket that is neither is a link that bypasses the wires.

    For each matched socket the kernel's bytes received and acknowledged are
    compared with the wire's counters for that connection and side; a
    difference over `slack` bytes (bytes in flight while the two are read)
    is reported. UDP: every node socket other than its facilitator ports
    (P, P + 1) is listed; a direct-link session socket shows there."""
    pids = {n.proc.pid: name for name, n in mesh.nodes.items() if n.proc and n.proc.poll() is None}
    api_ports = {n.port + 1 for n in mesh.nodes.values()}
    mesh_ports = {n.port for n in mesh.nodes.values()}
    wires = [w for ws in getattr(mesh, "wires", {}).values() for w in ws]
    if getattr(mesh, "wire_log", None) is not None:
        mesh.wire_log.flush()
    conns: Dict[Tuple[str, int], Tuple[Any, Dict[str, Any], str]] = {}
    for w in wires:
        for c in w.connections():
            conns[tuple(c["client"])] = (w, c, "dialer")
            conns[tuple(c["upstream_local"])] = (w, c, "listener")
    wire_ports = {w.port for w in wires}
    socks = tcp_sockets(pids)
    matched, bypass, api, mismatch = [], [], 0, []
    for s in socks:
        lport, pport = s["local"][1], s["peer"][1]
        if lport in api_ports:
            api += 1
            continue
        if s["node"] and pport in wire_ports and (s["local"][0], lport) in conns:
            key = (s["local"][0], lport)
        elif (s["peer"][0], pport) in conns:
            key = (s["peer"][0], pport)
        else:
            if lport in mesh_ports or pport in mesh_ports or pport in wire_ports:
                bypass.append({"node": s["node"], "local": s["local"], "peer": s["peer"], "rx": s["rx"], "tx": s["tx"]})
            else:
                api += 1  # an outbound HTTP call of the node's own (not a mesh port)
            continue
        w, c, role = conns[key]
        b = c["bytes"]
        # The dialer sends fwd (wire reads it: fwd_in) and receives rev (wire wrote it: rev_out).
        want_tx, want_rx = (b["fwd_in"], b["rev_out"]) if role == "dialer" else (b["rev_in"], b["fwd_out"])
        row = {"node": s["node"], "link": w.name, "c": c["c"], "role": role, "kernel_tx": s["tx"], "kernel_rx": s["rx"],
               "wire_tx": want_tx, "wire_rx": want_rx}
        matched.append(row)
        if abs(s["tx"] - want_tx) > slack or abs(s["rx"] - want_rx) > slack:
            mismatch.append(row)
    udp = [u for u in udp_sockets(pids)
           if u["local"][1] not in {mesh.nodes[u["node"]].port, mesh.nodes[u["node"]].port + 1}]
    # A node's other UDP sockets are direct-link session (and probe) sockets.
    # One the wires map has spoken to its facilitator through a wire, so the
    # address its peers punch is the wire's mapping (see `UdpSwitch`).
    switch = getattr(mesh, "wire_switch", None)
    mapped_ports = set()
    if switch is not None:
        with switch.lock:
            mapped_ports = {c[1] for c in switch.by_client}
    for u in udp:
        u["mapped"] = u["local"][1] in mapped_ports
    per_node: Dict[str, Dict[str, int]] = {}
    for r in matched:
        d = per_node.setdefault(r["node"], {"kernel_tx": 0, "kernel_rx": 0, "wire_tx": 0, "wire_rx": 0, "sockets": 0})
        for k in ("kernel_tx", "kernel_rx", "wire_tx", "wire_rx"):
            d[k] += r[k]
        d["sockets"] += 1
    return {"ok": not bypass and not mismatch and bool(matched), "matched": len(matched), "bypass": bypass,
            "udp_unmapped": [u for u in udp if not u["mapped"]],
            "mismatch": mismatch, "api_sockets": api, "per_node": per_node, "udp_other": udp,
            "wire_connections": sum(len(w.connections()) for w in wires)}
