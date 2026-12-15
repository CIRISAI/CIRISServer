"""wire.WireLink with no node: an echo or sink on loopback stands for the
listening node, a plain socket for the dialing one.

    python3 -m unittest harness.native.tests.test_wire

Ports: an ephemeral port for each server; wires take ports from the band
HARNESS_PORT_LO..HARNESS_PORT_HI (default 4600-4799) checked free first.
"""
from __future__ import annotations

import hashlib
import os
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import List, Tuple

from harness.native.wire import UdpSwitch, WireLink, WireLog, read_log, throughput

LO = int(os.environ.get("HARNESS_PORT_LO", "4600"))
HI = int(os.environ.get("HARNESS_PORT_HI", "4799"))
_taken: set = set()


def free_pair() -> int:
    """A port q with q and q + 1 free for TCP and UDP, from the band's top."""
    for q in range(HI - 1, LO, -2):
        if q in _taken:
            continue
        ok = True
        for p in (q, q + 1):
            for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                with socket.socket(socket.AF_INET, kind) as s:
                    if kind == socket.SOCK_STREAM:
                        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    try:
                        s.bind(("127.0.0.1", p))
                    except OSError:
                        ok = False
        if ok:
            _taken.add(q)
            return q
    raise RuntimeError("no free port pair in the band")


class Echo:
    """A TCP server that echoes every byte (`echo`) or swallows them and
    reports arrival times (`sink`)."""

    def __init__(self, mode: str = "echo") -> None:
        self.mode = mode
        self.srv = socket.socket()
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(8)
        self.addr = self.srv.getsockname()
        self.got: List[Tuple[float, int]] = []
        self.data = bytearray()
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while True:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()

    def _serve(self, c: socket.socket) -> None:
        try:
            while True:
                d = c.recv(65536)
                if not d:
                    break
                if self.mode == "echo":
                    c.sendall(d)
                else:
                    self.got.append((time.monotonic(), len(d)))
                    self.data += d
        except OSError:
            pass
        c.close()

    def close(self) -> None:
        self.srv.close()


class UdpSink:
    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
        self.sock.bind(("127.0.0.1", 0))
        self.addr = self.sock.getsockname()
        self.seqs: List[int] = []
        self.senders: List[Tuple[str, int]] = []
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self) -> None:
        while True:
            try:
                d, a = self.sock.recvfrom(65535)
            except OSError:
                return
            self.seqs.append(int.from_bytes(d[:4], "big"))
            self.senders.append(a)
            if d[4:5] == b"E":
                self.sock.sendto(d, a)

    def close(self) -> None:
        self.sock.close()


def recv_exact(s: socket.socket, n: int, timeout: float = 30) -> bytes:
    s.settimeout(timeout)
    buf = bytearray()
    while len(buf) < n:
        d = s.recv(min(65536, n - len(buf)))
        if not d:
            break
        buf += d
    return bytes(buf)


class WireTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.log = WireLog(Path(self.tmp.name) / "wire.jsonl")
        self.closers: List = []

    def tearDown(self) -> None:
        for c in reversed(self.closers):
            c.close()
        self.log.close()
        self.tmp.cleanup()
        _taken.clear()

    def link(self, target: Tuple[str, int], name: str = "bob>canonical", udp: bool = False,
             switch: UdpSwitch = None, seed: int = 7) -> WireLink:
        src, dst = name.split(">")
        w = WireLink(name, src, dst, target, free_pair(), log=self.log, udp=udp, switch=switch, seed=seed)
        self.closers.append(w)
        return w

    def server(self, mode: str = "echo") -> Echo:
        e = Echo(mode)
        self.closers.append(e)
        return e

    def records(self) -> List[dict]:
        self.log.flush()
        return read_log(self.log.path)

    # ── the log ──

    def test_log_records(self) -> None:
        e = self.server()
        w = self.link(e.addr)
        c = socket.create_connection(("127.0.0.1", w.port))
        c.sendall(b"x" * 1000)
        self.assertEqual(recv_exact(c, 1000), b"x" * 1000)
        c.close()
        time.sleep(0.3)
        rs = self.records()
        evs = [(r["ev"], r["dir"], r["side"]) for r in rs]
        self.assertIn(("open", "fwd", "in"), evs)
        self.assertIn(("close", "fwd", "in"), evs)
        for want in (("fwd", "in"), ("fwd", "out"), ("rev", "in"), ("rev", "out")):
            n = sum(r["n"] for r in rs if r["ev"] == "data" and (r["dir"], r["side"]) == want)
            self.assertEqual(n, 1000, want)
        for r in rs:
            for k in ("t", "m", "link", "src", "dst", "dir", "proto", "side", "ev"):
                self.assertIn(k, r)
            self.assertEqual((r["link"], r["src"], r["dst"], r["proto"]), ("bob>canonical", "bob", "canonical", "tcp"))
            if r["ev"] in ("data", "lost"):
                self.assertIsInstance(r["n"], int)
        # out never precedes in, per direction
        for d in ("fwd", "rev"):
            t_in = min(r["m"] for r in rs if r["ev"] == "data" and r["dir"] == d and r["side"] == "in")
            t_out = min(r["m"] for r in rs if r["ev"] == "data" and r["dir"] == d and r["side"] == "out")
            self.assertLessEqual(t_in, t_out)

    def test_counters_match_bytes(self) -> None:
        e = self.server()
        w = self.link(e.addr)
        c = socket.create_connection(("127.0.0.1", w.port))
        c.sendall(os.urandom(50_000))
        recv_exact(c, 50_000)
        # The wire counts a piece after its send returns: give it a moment.
        deadline = time.monotonic() + 2
        while w.connections()[0]["bytes"]["rev_out"] < 50_000 and time.monotonic() < deadline:
            time.sleep(0.01)
        conns = w.connections()
        self.assertEqual(len(conns), 1)
        self.assertEqual(conns[0]["bytes"], {"fwd_in": 50_000, "fwd_out": 50_000, "rev_in": 50_000, "rev_out": 50_000})
        self.assertEqual(tuple(conns[0]["client"]), c.getsockname())
        c.close()

    # ── rate cap ──

    def test_rate_cap_accuracy(self) -> None:
        for kbit in (250, 2000):
            with self.subTest(kbit=kbit):
                e = self.server("sink")
                w = self.link(e.addr, name=f"r{kbit}>sink")
                w.impair(rate_kbit=kbit, direction="fwd")
                secs = 3.0
                size = int(kbit * 1000 / 8 * secs)
                c = socket.create_connection(("127.0.0.1", w.port))
                t0 = time.monotonic()
                threading.Thread(target=c.sendall, args=(os.urandom(size),), daemon=True).start()
                deadline = t0 + secs * 3
                while len(e.data) < size and time.monotonic() < deadline:
                    time.sleep(0.01)
                took = time.monotonic() - t0
                self.assertEqual(len(e.data), size)
                measured = size * 8 / 1000 / took
                self.assertLess(abs(measured - kbit) / kbit, 0.10, f"{measured:.1f} kbit/s vs cap {kbit}")
                # the log measures the same
                rs = self.records()
                tp = throughput(rs, w.name, "fwd", "out")
                self.assertLess(abs(tp["kbit_s"] - kbit) / kbit, 0.10, tp)
                c.close()

    def test_rate_cap_shared_by_connections(self) -> None:
        e = self.server("sink")
        w = self.link(e.addr)
        w.impair(rate_kbit=800, direction="fwd")
        size = 100_000   # two of them: 200 KB at 100 KB/s = 2 s
        cs = [socket.create_connection(("127.0.0.1", w.port)) for _ in range(2)]
        t0 = time.monotonic()
        for c in cs:
            threading.Thread(target=c.sendall, args=(os.urandom(size),), daemon=True).start()
        while len(e.data) < 2 * size and time.monotonic() < t0 + 10:
            time.sleep(0.01)
        took = time.monotonic() - t0
        self.assertEqual(len(e.data), 2 * size)
        self.assertLess(abs(took - 2.0) / 2.0, 0.10, took)
        for c in cs:
            c.close()

    # ── delay ──

    def test_delay_and_jitter(self) -> None:
        e = self.server()
        w = self.link(e.addr)
        c = socket.create_connection(("127.0.0.1", w.port))
        c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        c.sendall(b"a")
        recv_exact(c, 1)
        w.impair(delay_ms=100)
        rtts = []
        for _ in range(5):
            t0 = time.monotonic()
            c.sendall(b"ping")
            self.assertEqual(recv_exact(c, 4), b"ping")
            rtts.append(time.monotonic() - t0)
        self.assertTrue(all(0.195 < r < 0.26 for r in rtts), rtts)
        w.impair(delay_ms=50, jitter_ms=40)
        rtts = []
        for _ in range(20):
            t0 = time.monotonic()
            c.sendall(b"ping")
            self.assertEqual(recv_exact(c, 4), b"ping")
            rtts.append(time.monotonic() - t0)
        self.assertTrue(all(0.015 < r < 0.20 for r in rtts), rtts)
        self.assertGreater(max(rtts) - min(rtts), 0.02, rtts)
        w.clear()
        t0 = time.monotonic()
        c.sendall(b"ping")
        recv_exact(c, 4)
        self.assertLess(time.monotonic() - t0, 0.05)
        c.close()

    def test_delay_is_one_way(self) -> None:
        e = self.server()
        w = self.link(e.addr)
        w.impair(delay_ms=150, direction="rev")
        c = socket.create_connection(("127.0.0.1", w.port))
        t0 = time.monotonic()
        c.sendall(b"ping")
        recv_exact(c, 4)
        self.assertTrue(0.145 < time.monotonic() - t0 < 0.22)
        rs = self.records()
        fwd_in = [r["m"] for r in rs if r["ev"] == "data" and r["dir"] == "fwd" and r["side"] == "in"][0]
        fwd_out = [r["m"] for r in rs if r["ev"] == "data" and r["dir"] == "fwd" and r["side"] == "out"][0]
        self.assertLess(fwd_out - fwd_in, 0.02)
        c.close()

    # ── TCP integrity under every impairment ──

    def test_tcp_integrity(self) -> None:
        cases = {
            "rate": dict(rate_kbit=6000),
            "delay_jitter": dict(delay_ms=20, jitter_ms=19),
            "loss": dict(loss=0.05),
            "loss_burst": dict(loss=0.1, loss_burst=4),
            "all": dict(rate_kbit=8000, delay_ms=10, jitter_ms=10, loss=0.03, loss_burst=3),
        }
        for label, kw in cases.items():
            with self.subTest(label):
                e = self.server()
                w = self.link(e.addr, name=f"{label}>echo")
                w.impair(**kw)
                c = socket.create_connection(("127.0.0.1", w.port))
                data = os.urandom(300_000)
                threading.Thread(target=c.sendall, args=(data,), daemon=True).start()
                back = recv_exact(c, len(data), timeout=60)
                self.assertEqual(hashlib.sha256(back).hexdigest(), hashlib.sha256(data).hexdigest())
                c.close()

    def test_tcp_loss_stalls(self) -> None:
        e = self.server()
        w = self.link(e.addr)
        w.impair(loss=1.0, direction="fwd")
        c = socket.create_connection(("127.0.0.1", w.port))
        t0 = time.monotonic()
        c.sendall(b"ping")
        self.assertEqual(recv_exact(c, 4), b"ping")
        took = time.monotonic() - t0
        self.assertTrue(0.19 < took < 0.3, took)
        rs = self.records()
        self.assertTrue(any(r["ev"] == "lost" and r["proto"] == "tcp" and r["n"] == 4 for r in rs))
        c.close()

    # ── UDP ──

    def _udp_run(self, w: WireLink, sink: UdpSink, n: int) -> List[int]:
        c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.closers.append(c)
        for i in range(n):
            c.sendto(i.to_bytes(4, "big") + b"." * 60, ("127.0.0.1", w.port))
            if i % 20 == 19:
                time.sleep(0.002)   # paced, so the kernel's socket buffers drop nothing
        time.sleep(0.5)
        return sorted(set(sink.seqs))

    def test_udp_loss_rate(self) -> None:
        sink = UdpSink()
        self.closers.append(sink)
        w = self.link(sink.addr, udp=True)
        w.impair(loss=0.1, direction="fwd")
        n = 20_000
        got = self._udp_run(w, sink, n)
        rate = 1 - len(got) / n
        lost = sum(1 for r in self.records() if r["ev"] == "lost" and r["proto"] == "udp")
        self.assertEqual(lost, n - len(got), "every datagram not delivered is a lost record")
        self.assertLess(abs(rate - 0.1), 0.012, rate)

    def test_udp_loss_burst(self) -> None:
        sink = UdpSink()
        self.closers.append(sink)
        w = self.link(sink.addr, udp=True)
        w.impair(loss=0.1, loss_burst=5, direction="fwd")
        n = 30_000
        got = set(self._udp_run(w, sink, n))
        missing = [i for i in range(n) if i not in got]
        rate = len(missing) / n
        runs, prev = [], None
        for i in missing:
            if prev is not None and i == prev + 1:
                runs[-1] += 1
            else:
                runs.append(1)
            prev = i
        mean_run = sum(runs) / len(runs)
        self.assertLess(abs(rate - 0.1), 0.025, rate)
        self.assertLess(abs(mean_run - 5) / 5, 0.25, mean_run)
        # independent loss has runs near 1/(1-p) = 1.11
        w.impair(loss=0.1, direction="fwd")

    def test_udp_reply_and_rate(self) -> None:
        sink = UdpSink()
        self.closers.append(sink)
        w = self.link(sink.addr, udp=True)
        c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.closers.append(c)
        c.settimeout(2)
        c.sendto((1).to_bytes(4, "big") + b"E", ("127.0.0.1", w.port))
        d, a = c.recvfrom(100)
        # the reply comes from the port the client sent to; the listener saw the mapping
        self.assertEqual(a, ("127.0.0.1", w.port))
        self.assertNotEqual(sink.senders[0], c.getsockname())
        # the second port goes to target port + 1 (nothing there: no reply, but logged)
        c.sendto((2).to_bytes(4, "big"), ("127.0.0.1", w.port + 1))
        time.sleep(0.2)
        rs = self.records()
        self.assertTrue(any(r["proto"] == "udp" and r.get("port") == 1 and r["side"] == "in" for r in rs))
        # rate cap with a bounded queue drops the excess
        w.impair(rate_kbit=400, direction="fwd", queue_ms=100)
        sink.seqs.clear()
        t0 = time.monotonic()
        sent = 0
        while time.monotonic() - t0 < 2.0:
            c.sendto((9).to_bytes(4, "big") + b"." * 996, ("127.0.0.1", w.port))
            sent += 1000
            time.sleep(0.001)
        time.sleep(0.3)
        delivered = len(sink.seqs) * 1000
        kbit = delivered * 8 / 1000 / 2.0
        self.assertLess(kbit, 400 * 1.12, kbit)
        self.assertGreater(kbit, 400 * 0.85, kbit)
        self.assertTrue(any(r.get("why") == "queue" for r in self.records()))

    def test_udp_punched_path(self) -> None:
        """Two nodes behind two wires on one switch: B sends to A's mapping
        and A sees it come from B's mapping (two full-cone NATs)."""
        sink = UdpSink()
        self.closers.append(sink)
        sw = UdpSwitch()
        wa = self.link(sink.addr, name="alice>canonical", udp=True, switch=sw)
        wb = self.link(sink.addr, name="bob>canonical", udp=True, switch=sw)
        a = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        b = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.closers += [a, b]
        a.bind(("127.0.0.1", 0))
        b.bind(("127.0.0.1", 0))
        a.sendto((1).to_bytes(4, "big"), ("127.0.0.1", wa.port))
        b.sendto((2).to_bytes(4, "big"), ("127.0.0.1", wb.port))
        time.sleep(0.2)
        ma, mb = sink.senders[sink.seqs.index(1)], sink.senders[sink.seqs.index(2)]
        a.settimeout(2)
        b.sendto(b"hello-a", ma)
        d, frm = a.recvfrom(100)
        self.assertEqual((d, frm), (b"hello-a", mb))
        wb.impair(delay_ms=100, direction="fwd")
        t0 = time.monotonic()
        b.sendto(b"slow", ma)
        d, _ = a.recvfrom(100)
        self.assertGreater(time.monotonic() - t0, 0.095)
        rs = self.records()
        self.assertTrue(any(r["link"] == "bob>alice" and r.get("path") == "punched" for r in rs))

    # ── drop ──

    def test_drop(self) -> None:
        e = self.server()
        w = self.link(e.addr)
        c = socket.create_connection(("127.0.0.1", w.port))
        c.sendall(b"x")
        recv_exact(c, 1)
        self.assertEqual(w.drop(hold=1.0), 1)
        self.assertEqual(recv_exact(c, 1, timeout=2), b"")
        c2 = socket.create_connection(("127.0.0.1", w.port))
        self.assertEqual(recv_exact(c2, 1, timeout=2), b"")   # refused: closed at once
        time.sleep(1.1)
        c3 = socket.create_connection(("127.0.0.1", w.port))
        c3.sendall(b"y")
        self.assertEqual(recv_exact(c3, 1), b"y")
        self.assertTrue(any(r["ev"] == "drop" for r in self.records()))
        for s in (c, c2, c3):
            s.close()


if __name__ == "__main__":
    unittest.main()
