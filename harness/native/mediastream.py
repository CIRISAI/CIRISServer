"""Continuous call media for the harness: a paced sender, a receiver per
member, and the numbers around room events.

A member's frames socket (`WS /v1/chat/{room}/call/frames`, call_frames v1,
src/call_frames.rs) carries what the member publishes and every frame of the
call it receives. This module puts a realistic stream on it and reads what
arrives:

- `MediaSocket`: the socket, with a send lock (a ping is answered from the
  reader thread) and the whole frame masked at once.
- `Sender`: audio-like and video-like frames on one schedule that does not
  drift (frame k of a kind is due at t0 + k / fps). A frame more than two
  intervals late is skipped, as a real-time encoder skips it, and counted.
- `Receiver`: parses the node's v1 header and this module's payload header,
  and hands each frame to the `Trace`.
- `Trace`: every frame sent and received, the marks, and the metrics over any
  window. It is plain data: the unit tests (tests/test_mediastream.py) feed it
  synthetic traces with no node.

PAYLOAD HEADER (big-endian, 26 bytes), then padding to the frame's size:

    magic "HXMS" | version u8 (=1) | kind u8 (1 audio, 2 video, 3 keyframe)
    | stream tag [8] | seq u32 | send time u64 (wall clock, ns)

`seq` counts per (stream tag, media), media being audio or video; a keyframe
takes the next video number. Every member runs on this host, so the send time
and the receive time are read from one clock.

THE STREAM SHAPE (`Shape`, the defaults):

- audio: 50 frames/s, 160 B (a 20 ms Opus packet at ~64 kbit/s is 160 B).
  An audio frame is codec 0xFF at layer (0,0,0) and is never fragmented: it
  must fit one chunk, edge's `BASE_FRAME_BUDGET` = 245 B (edge v47.4.4
  src/call/wire.rs: 401 B chunk plaintext less 156 B of header, tags and
  trailer). 160 B is under it.
- video: 30 frames/s, 600 B delta frames, a 6,000 B keyframe every 60th
  frame (every 2 s). Video is codec 0x01 at the base layer; the node
  publishes it with fragment framing (a frame over 237 B is split, edge
  `MAX_FRAME_BYTES` = 1 MiB). Payload ~168 kbit/s video + 64 kbit/s audio.
  The node allows video only while the call has two people
  (`VIDEO_MAX_PEOPLE`, src/call_routes.rs): a call of three is audio only.

METRICS (`Trace.window`), per (receiver, sender, media), over frames SENT in
the window (delivery) or RECEIVED in it (freezes):

- delivery %: frames received (by the end of the trace) / frames sent.
- on-time %: frames received with latency under 800 ms (edge's video send
  deadline, `VIDEO_DEADLINE_MS`) / frames sent.
- latency p50/p95/p99 (ms) of the frames received.
- freezes: a gap between consecutive received frames of 200 ms or more
  (video) or 100 ms or more (audio); count and total gap time.
- lost (sequence gaps), duplicated, reordered (arrived after a higher seq).
- first frame: when the first frame of the window arrived.
"""
from __future__ import annotations

import os
import socket
import struct
import threading
import time
import json
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

MAGIC = b"HXMS"
VERSION = 1
HDR = struct.Struct(">4sBB8sIQ")
HDR_LEN = HDR.size  # 26

KIND_AUDIO, KIND_VIDEO, KIND_KEY = 1, 2, 3
KIND_NAME = {KIND_AUDIO: "audio", KIND_VIDEO: "video", KIND_KEY: "keyframe"}
MEDIA_OF = {KIND_AUDIO: "audio", KIND_VIDEO: "video", KIND_KEY: "video"}

CODEC_OPAQUE = 0xFF  # audio in call_frames v1
CODEC_VIDEO = 0x01

ON_TIME_MS = 800.0
FREEZE_MS = {"video": 200.0, "audio": 100.0}
# Audio frames must fit one chunk (edge BASE_FRAME_BUDGET).
AUDIO_MAX_BYTES = 245


def now_ns() -> int:
    return time.time_ns()


# ── the frame layouts ───────────────────────────────────────────────────────


def payload(tag: bytes, kind: int, seq: int, send_ns: int, size: int) -> bytes:
    """This module's payload: the header, then zero padding to `size`."""
    head = HDR.pack(MAGIC, VERSION, kind, tag, seq & 0xFFFFFFFF, send_ns)
    return head + bytes(max(0, size - HDR_LEN))


def parse_payload(buf: bytes) -> Optional[Tuple[int, bytes, int, int]]:
    """(kind, tag, seq, send_ns), or None when the payload is not ours."""
    if len(buf) < HDR_LEN:
        return None
    magic, ver, kind, tag, seq, sent = HDR.unpack_from(buf)
    if magic != MAGIC or ver != VERSION or kind not in KIND_NAME:
        return None
    return kind, tag, seq, sent


def outgoing(codec: int, body: bytes) -> bytes:
    """A client → node frame: ver | codec | spatial | temporal | quality | body."""
    return bytes([1, codec, 0, 0, 0]) + body


def parse_incoming(buf: bytes) -> Optional[Dict[str, Any]]:
    """A node → client frame (call_frames v1, src/call_frames.rs):
    ver | codec | s | t | q | pub_len u16 | publisher | stream_id[32]
    | epoch u64 | chunk_seq u64 | source_ts_ms u64 | flags u8 | frame_seq u32 | payload.
    None when it does not parse."""
    if len(buf) < 7 or buf[0] != 1:
        return None
    n = struct.unpack_from(">H", buf, 5)[0]
    at = 7 + n
    if len(buf) < at + 32 + 8 + 8 + 8 + 1 + 4:
        return None
    publisher = buf[7:at].decode(errors="replace")
    at += 32
    epoch, chunk_seq, source_ts_ms = struct.unpack_from(">QQQ", buf, at)
    at += 24
    at += 1 + 4
    return {"codec": buf[1], "publisher": publisher, "epoch": epoch, "chunk_seq": chunk_seq,
            "source_ts_ms": source_ts_ms, "payload": buf[at:]}


# ── the stream shape ────────────────────────────────────────────────────────


@dataclass
class Shape:
    audio: bool = True
    audio_fps: float = 50.0
    audio_bytes: int = 160
    video: bool = True
    video_fps: float = 30.0
    video_bytes: int = 600
    key_bytes: int = 6000
    key_every: int = 60

    def describe(self) -> Dict[str, Any]:
        d: Dict[str, Any] = {}
        if self.audio:
            d["audio"] = f"{self.audio_fps:g}/s x {self.audio_bytes} B"
        if self.video:
            d["video"] = (f"{self.video_fps:g}/s x {self.video_bytes} B, keyframe {self.key_bytes} B "
                          f"every {self.key_every} frames")
        kbit = (self.audio_fps * self.audio_bytes if self.audio else 0) * 8 / 1000
        if self.video:
            per_s = self.video_fps * (self.video_bytes * (self.key_every - 1) + self.key_bytes) / self.key_every
            kbit += per_s * 8 / 1000
        d["payload_kbit_s"] = round(kbit, 1)
        return d


AUDIO_ONLY = Shape(video=False)


# ── the trace and its metrics ───────────────────────────────────────────────


def _pct(xs: List[float], p: float) -> Optional[float]:
    if not xs:
        return None
    s = sorted(xs)
    k = min(len(s) - 1, max(0, int(round(p / 100.0 * (len(s) - 1)))))
    return round(s[k], 1)


@dataclass
class Sent:
    seq: int
    kind: int
    t: int  # ns


@dataclass
class Got:
    seq: int
    kind: int
    sent: int  # ns
    t: int     # ns
    epoch: int = 0


class Trace:
    """Every frame sent and received, and the marks. Times are wall-clock ns.

    `sent[(sender, media)]` and `got[(receiver, sender, media)]` are lists in
    the order the frames were sent / arrived."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.sent: Dict[Tuple[str, str], List[Sent]] = {}
        self.got: Dict[Tuple[str, str, str], List[Got]] = {}
        self.tags: Dict[bytes, str] = {}
        self.marks: Dict[str, int] = {}
        self.events: List[Tuple[int, str, Dict[str, Any]]] = []
        self.foreign: Dict[str, int] = {}

    # -- recording --

    def tag(self, name: str) -> bytes:
        t = (name.encode() + b"\0" * 8)[:8] if len(name) <= 8 else os.urandom(8)
        with self.lock:
            while t in self.tags and self.tags[t] != name:
                t = os.urandom(8)
            self.tags[t] = name
        return t

    def on_sent(self, sender: str, kind: int, seq: int, t: int) -> None:
        with self.lock:
            self.sent.setdefault((sender, MEDIA_OF[kind]), []).append(Sent(seq, kind, t))

    def on_got(self, receiver: str, sender: str, kind: int, seq: int, sent: int, t: int, epoch: int = 0) -> None:
        with self.lock:
            self.got.setdefault((receiver, sender, MEDIA_OF[kind]), []).append(Got(seq, kind, sent, t, epoch))

    def on_event(self, member: str, ev: Dict[str, Any], t: Optional[int] = None) -> None:
        with self.lock:
            self.events.append((t or now_ns(), member, ev))

    def mark(self, name: str, t: Optional[int] = None) -> int:
        t = t if t is not None else now_ns()
        with self.lock:
            self.marks[name] = t
        return t

    # -- metrics --

    def streams(self) -> List[Tuple[str, str, str]]:
        """Every (receiver, sender, media) that was sent to or received on."""
        with self.lock:
            return sorted(self.got)

    def stats(self, rx: str, tx: str, media: str, t0: int, t1: int,
              receivers_from: Optional[int] = None) -> Dict[str, Any]:
        """One stream's numbers over [t0, t1). Delivery counts frames SENT in
        the window; freezes and first frame count frames RECEIVED in it.
        `receivers_from`: frames sent before this instant are not expected
        (a member who joined later)."""
        with self.lock:
            sent = [s for s in self.sent.get((tx, media), []) if t0 <= s.t < t1
                    and (receivers_from is None or s.t >= receivers_from)]
            got_all = list(self.got.get((rx, tx, media), []))
        sent_seqs = {s.seq for s in sent}
        first_of: Dict[int, Got] = {}
        dups = reord = 0
        high = -1
        for g in got_all:
            if g.seq in first_of:
                dups += 1
                continue
            first_of[g.seq] = g
            if g.seq < high:
                reord += 1
            high = max(high, g.seq)
        if sent:
            delivered = [first_of[q] for q in sent_seqs if q in first_of]
            expected = len(sent_seqs)
        else:
            # No sender record: the sequence range received in the window.
            win = [g for g in first_of.values() if t0 <= g.sent < t1]
            delivered = win
            expected = (max(g.seq for g in win) - min(g.seq for g in win) + 1) if win else 0
        lat = [(g.t - g.sent) / 1e6 for g in delivered]
        on_time = sum(1 for x in lat if x < ON_TIME_MS)
        # Sequence-gap loss over what arrived with send time in the window.
        in_win = sorted(g.seq for g in first_of.values() if t0 <= g.sent < t1)
        gap_lost = (in_win[-1] - in_win[0] + 1 - len(in_win)) if in_win else 0
        # Freezes over arrivals in the window, anchored on the last arrival before it.
        arr = sorted(g.t for g in got_all)
        prev = None
        for x in arr:
            if x < t0:
                prev = x
        thr = FREEZE_MS[media]
        freezes, freeze_ms, longest = 0, 0.0, 0.0
        first = None
        for x in arr:
            if x < t0:
                continue
            if x >= t1:
                break
            if first is None:
                first = x
            if prev is not None:
                gap = (x - prev) / 1e6
                longest = max(longest, gap)
                if gap >= thr:
                    freezes += 1
                    freeze_ms += gap
            prev = x
        keys_sent = sum(1 for s in sent if s.kind == KIND_KEY)
        keys_got = sum(1 for s in sent if s.kind == KIND_KEY and s.seq in first_of)
        out = {
            "sent": expected,
            "received": len(delivered),
            "delivery_pct": round(100.0 * len(delivered) / expected, 2) if expected else None,
            "on_time_pct": round(100.0 * on_time / expected, 2) if expected else None,
            "p50_ms": _pct(lat, 50), "p95_ms": _pct(lat, 95), "p99_ms": _pct(lat, 99),
            "lost_gaps": gap_lost, "duplicated": dups, "reordered": reord,
            "freezes": freezes, "freeze_ms": round(freeze_ms, 1), "longest_gap_ms": round(longest, 1),
            "first_frame_ns": first,
        }
        if media == "video":
            out["keyframes_sent"], out["keyframes_received"] = keys_sent, keys_got
        return out

    def window(self, t0: int, t1: int, only: Optional[Callable[[Tuple[str, str, str]], bool]] = None,
               starts: Optional[Dict[str, int]] = None) -> Dict[str, Dict[str, Any]]:
        """Every stream's numbers over [t0, t1), keyed `rx<-tx:media`.
        `starts[rx]`: frames sent before it are not expected at rx."""
        keys = set(self.streams())
        with self.lock:
            senders = list(self.sent)
            rxs = {k[0] for k in keys} | set(self.tags.values())
        for (tx, media) in senders:
            for rx in rxs:
                if rx != tx:
                    keys.add((rx, tx, media))
        out = {}
        for k in sorted(keys):
            if only and not only(k):
                continue
            rf = (starts or {}).get(k[0])
            out[f"{k[0]}<-{k[1]}:{k[2]}"] = self.stats(*k, t0, t1, receivers_from=rf)
        return out

    @staticmethod
    def total(per: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
        """Many streams folded: sums, the worst latency percentiles, the
        lowest delivery."""
        if not per:
            return {}
        sent = sum(v["sent"] for v in per.values())
        rec = sum(v["received"] for v in per.values())
        on = sum((v["on_time_pct"] or 0) * v["sent"] / 100.0 for v in per.values())
        def worst(k: str) -> Optional[float]:
            xs = [v[k] for v in per.values() if v.get(k) is not None]
            return max(xs) if xs else None
        lows = [v["delivery_pct"] for v in per.values() if v["delivery_pct"] is not None]
        return {"streams": len(per), "sent": sent, "received": rec,
                "delivery_pct": round(100.0 * rec / sent, 2) if sent else None,
                "on_time_pct": round(100.0 * on / sent, 2) if sent else None,
                "worst_stream_delivery_pct": min(lows) if lows else None,
                "p50_ms": worst("p50_ms"), "p95_ms": worst("p95_ms"), "p99_ms": worst("p99_ms"),
                "freezes": sum(v["freezes"] for v in per.values()),
                "freeze_ms": round(sum(v["freeze_ms"] for v in per.values()), 1),
                "lost_gaps": sum(v["lost_gaps"] for v in per.values()),
                "duplicated": sum(v["duplicated"] for v in per.values()),
                "reordered": sum(v["reordered"] for v in per.values())}

    def gap_at(self, rx: str, tx: str, media: str, t: int, t_end: int) -> Optional[float]:
        """The longest interval with no frame received on this stream that
        spans or follows `t`, up to `t_end` (ms). An interval still open at
        `t_end` counts up to `t_end`. None when nothing arrived before `t`
        and nothing after (the stream never ran)."""
        with self.lock:
            arr = sorted(g.t for g in self.got.get((rx, tx, media), []))
        before = [x for x in arr if x < t]
        after = [x for x in arr if t <= x < t_end]
        if not before and not after:
            return None
        pts = ([before[-1]] if before else [t]) + after
        longest = 0.0
        for a, b in zip(pts, pts[1:]):
            longest = max(longest, (b - a) / 1e6)
        longest = max(longest, (t_end - pts[-1]) / 1e6)
        return round(longest, 1)

    def recovery(self, rx: str, tx: str, media: str, t: int, t_end: int, level: Optional[float],
                 bucket_s: float = 1.0, points: float = 2.0) -> Optional[float]:
        """Seconds from `t` to the start of the first `bucket_s` bucket (by
        send time) from which every bucket up to `t_end` delivers on time
        within `points` of `level`. 0.0: never below. None: still below in
        the last bucket, or no level to compare with."""
        if level is None:
            return None
        b = int(bucket_s * 1e9)
        n = max(1, (t_end - t) // b)
        ok = []
        for i in range(n):
            s = self.stats(rx, tx, media, t + i * b, t + (i + 1) * b)
            v = s["on_time_pct"]
            ok.append(v is not None and v >= level - points)
        if all(ok):
            return 0.0
        if not ok[-1]:
            return None
        last_bad = max(i for i, x in enumerate(ok) if not x)
        return round((last_bad + 1) * bucket_s, 1)

    def around(self, name: str, before_s: float, after_s: float,
               only: Optional[Callable[[Tuple[str, str, str]], bool]] = None,
               starts: Optional[Dict[str, int]] = None) -> Dict[str, Any]:
        """The numbers before and after mark `name`, the media gap at it, the
        recovery time per stream, and each stream's first frame after it."""
        t = self.marks[name]
        t_b, t_a = t - int(before_s * 1e9), t + int(after_s * 1e9)
        before = self.window(t_b, t, only, starts)
        after = self.window(t, t_a, only, starts)
        gaps, recov, first = {}, {}, {}
        for key, b in before.items():
            rx, rest = key.split("<-", 1)
            tx, media = rest.rsplit(":", 1)
            gaps[key] = self.gap_at(rx, tx, media, t, t_a)
            recov[key] = self.recovery(rx, tx, media, t, t_a, b["on_time_pct"])
        for key, a in after.items():
            ff = a.get("first_frame_ns")
            first[key] = round((ff - t) / 1e6, 1) if ff else None
            if key not in gaps:
                rx, rest = key.split("<-", 1)
                tx, media = rest.rsplit(":", 1)
                gaps[key] = self.gap_at(rx, tx, media, t, t_a)
        for d in (before, after):
            for v in d.values():
                v.pop("first_frame_ns", None)
        return {"mark": name, "before": before, "after": after, "before_total": self.total(before),
                "after_total": self.total(after), "gap_ms": gaps, "recovery_s": recov,
                "first_frame_ms": first}

    def events_of(self, member: Optional[str] = None) -> Dict[str, int]:
        out: Dict[str, int] = {}
        with self.lock:
            evs = list(self.events)
        for _, m, ev in evs:
            if member and m != member:
                continue
            k = str(ev.get("type", "?")) + (f":{ev.get('reason')}" if ev.get("reason") else "")
            out[k] = out.get(k, 0) + 1
        return out


# ── the socket ──────────────────────────────────────────────────────────────


def _mask(data: bytes, key: bytes) -> bytes:
    n = len(data)
    if not n:
        return b""
    k = (key * (n // 4 + 1))[:n]
    return (int.from_bytes(data, "big") ^ int.from_bytes(k, "big")).to_bytes(n, "big")


class MediaSocket:
    """The call frames socket for a stream: opened with the harness's own
    upgrade (`mesh.WebSocket`), then sent from one thread and read from
    another. Closing it LEAVES the call (the node's socket pump leaves the
    room's call when the socket ends)."""

    def __init__(self, url: str, room: str, token: str) -> None:
        from .mesh import WebSocket
        ws = WebSocket(url, f"/v1/chat/{room}/call/frames", token)
        self.sock: socket.socket = ws.sock
        self.buf = ws.buf
        self.sock.settimeout(None)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.send_lock = threading.Lock()
        self.closed = False

    def send(self, op: int, data: bytes) -> float:
        """Send one frame; the seconds the send blocked."""
        key = os.urandom(4)
        n = len(data)
        head = bytes([0x80 | op])
        if n < 126:
            head += bytes([0x80 | n])
        elif n < 65536:
            head += bytes([0x80 | 126]) + struct.pack(">H", n)
        else:
            head += bytes([0x80 | 127]) + struct.pack(">Q", n)
        frame = head + key + _mask(data, key)
        t = time.monotonic()
        with self.send_lock:
            self.sock.sendall(frame)
        return time.monotonic() - t

    def _read(self, n: int) -> bytes:
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise EOFError("socket closed")
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def recv(self) -> Tuple[int, bytes]:
        """(opcode, payload) of the next data frame; blocks. EOFError at the end."""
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
                data = _mask(data, mask)
            if op == 0x9:
                self.send(0xA, data)
                continue
            if op == 0x8:
                raise EOFError("close frame: " + data[2:].decode(errors="replace"))
            if op in (0x1, 0x2):
                return op, data

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        try:
            self.send(0x8, b"")
        except Exception:  # noqa: BLE001
            pass
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()


# ── one member: sender + receiver ───────────────────────────────────────────


class Member:
    """One member's stream on one call: a sender thread and a receiver thread
    over one `MediaSocket`."""

    BACKPRESSURE_S = 0.02  # a send that blocks this long is counted

    def __init__(self, trace: Trace, name: str, sock: MediaSocket, shape: Shape) -> None:
        self.trace, self.name, self.sock, self.shape = trace, name, sock, shape
        self.tag = trace.tag(name)
        self.stop_ev = threading.Event()
        self.started_ns = 0
        self.ended: Optional[str] = None  # why the socket ended, if it did
        self.ended_ns = 0
        self.stats = {"frames_sent": 0, "bytes_sent": 0, "skipped_late": 0, "backpressured_sends": 0,
                      "max_send_block_ms": 0.0, "max_behind_ms": 0.0, "send_errors": 0,
                      "frames_received": 0, "foreign_frames": 0, "unparsed": 0, "epochs_seen": []}
        self.threads: List[threading.Thread] = []

    def start(self, send: bool = True) -> None:
        self.started_ns = now_ns()
        r = threading.Thread(target=self._recv_loop, daemon=True, name=f"rx-{self.name}")
        r.start()
        self.threads.append(r)
        if send:
            s = threading.Thread(target=self._send_loop, daemon=True, name=f"tx-{self.name}")
            s.start()
            self.threads.append(s)

    def stop(self, close: bool = True) -> None:
        self.stop_ev.set()
        if close:
            self.sock.close()
        for t in self.threads:
            t.join(timeout=3)

    def _send_loop(self) -> None:
        sh = self.shape
        plan: List[Tuple[str, float]] = []
        if sh.audio:
            plan.append(("audio", 1.0 / sh.audio_fps))
        if sh.video:
            plan.append(("video", 1.0 / sh.video_fps))
        if not plan:
            return
        t0 = time.monotonic()
        k = {m: 0 for m, _ in plan}     # the next frame index of each media (schedule)
        seq = {m: 0 for m, _ in plan}   # the next sequence number of each media
        while not self.stop_ev.is_set():
            media, iv = min(plan, key=lambda p: k[p[0]] * p[1])
            due = t0 + k[media] * iv
            wait = due - time.monotonic()
            if wait > 0:
                if self.stop_ev.wait(wait):
                    break
            behind = time.monotonic() - due
            self.stats["max_behind_ms"] = max(self.stats["max_behind_ms"], round(behind * 1000, 1))
            idx = k[media]
            k[media] += 1
            if behind > 2 * iv:
                self.stats["skipped_late"] += 1
                continue
            if media == "audio":
                kind, size, codec = KIND_AUDIO, sh.audio_bytes, CODEC_OPAQUE
            else:
                key = idx % sh.key_every == 0
                kind = KIND_KEY if key else KIND_VIDEO
                size, codec = (sh.key_bytes if key else sh.video_bytes), CODEC_VIDEO
            t = now_ns()
            body = payload(self.tag, kind, seq[media], t, size)
            try:
                blocked = self.sock.send(0x2, outgoing(codec, body))
            except (OSError, EOFError) as e:
                self.stats["send_errors"] += 1
                self._end(f"send: {e!r}"[:200])
                break
            self.trace.on_sent(self.name, kind, seq[media], t)
            seq[media] += 1
            self.stats["frames_sent"] += 1
            self.stats["bytes_sent"] += len(body)
            if blocked >= self.BACKPRESSURE_S:
                self.stats["backpressured_sends"] += 1
            self.stats["max_send_block_ms"] = max(self.stats["max_send_block_ms"], round(blocked * 1000, 1))

    def _end(self, why: str) -> None:
        if self.ended is None:
            self.ended, self.ended_ns = why, now_ns()
            self.trace.on_event(self.name, {"type": "socket_ended", "why": why})

    def _recv_loop(self) -> None:
        tags = self.trace.tags
        while not self.stop_ev.is_set():
            try:
                op, data = self.sock.recv()
            except (OSError, EOFError, ValueError) as e:
                if not self.stop_ev.is_set():
                    self._end(f"recv: {e!r}"[:200])
                return
            t = now_ns()
            if op == 0x1:
                try:
                    ev = json.loads(data)
                except Exception:  # noqa: BLE001
                    continue
                if isinstance(ev, dict):
                    self.trace.on_event(self.name, ev, t)
                continue
            f = parse_incoming(data)
            if f is None:
                self.stats["unparsed"] += 1
                continue
            p = parse_payload(f["payload"])
            if p is None:
                self.stats["foreign_frames"] += 1
                continue
            kind, tag, seq, sent = p
            sender = tags.get(tag)
            if sender is None:
                self.stats["foreign_frames"] += 1
                continue
            self.stats["frames_received"] += 1
            if f["epoch"] not in self.stats["epochs_seen"] and len(self.stats["epochs_seen"]) < 32:
                self.stats["epochs_seen"].append(f["epoch"])
            self.trace.on_got(self.name, sender, kind, seq, sent, t, f["epoch"])
