"""The media stream's metrics on synthetic traces (no node).

    python3 -m unittest harness.native.tests.test_mediastream
"""
from __future__ import annotations

import struct
import threading
import time
import unittest

from harness.native import mediastream as ms

S = 1_000_000_000  # ns per second
T0 = 1_000 * S     # an arbitrary wall-clock origin


def build(secs: float = 10.0, lat_ms: float = 20.0, drop=lambda media, i, t: False,
          late=lambda media, i, t: 0.0, order=None, dup=lambda media, i: False,
          media_list=("audio", "video"), tx: str = "a", rx: str = "b") -> ms.Trace:
    """A trace of `tx` streaming to `rx`: audio 50/s, video 30/s (a keyframe
    every 60th). `drop(media, i, t_s)` loses frame i; `late` adds ms to its
    latency; `order(list)` reorders the arrivals; `dup` delivers twice."""
    tr = ms.Trace()
    tr.tag(tx)
    tr.tag(rx)
    for media in media_list:
        fps = 50.0 if media == "audio" else 30.0
        arrivals = []
        for i in range(int(secs * fps)):
            t = T0 + int(i * S / fps)
            kind = ms.KIND_AUDIO if media == "audio" else (ms.KIND_KEY if i % 60 == 0 else ms.KIND_VIDEO)
            tr.on_sent(tx, kind, i, t)
            if drop(media, i, i / fps):
                continue
            at = t + int((lat_ms + late(media, i, i / fps)) * 1e6)
            arrivals.append((at, kind, i, t))
            if dup(media, i):
                arrivals.append((at + 1, kind, i, t))
        if order:
            arrivals = order(arrivals)
        else:
            arrivals.sort()
        for at, kind, i, t in arrivals:
            tr.on_got(rx, tx, kind, i, t, at)
    return tr


def stats(tr: ms.Trace, media: str, t0: float = 0.0, t1: float = 10.0) -> dict:
    return tr.stats("b", "a", media, T0 + int(t0 * S), T0 + int(t1 * S))


class Layout(unittest.TestCase):
    def test_payload_round_trip(self) -> None:
        p = ms.payload(b"abcdefgh", ms.KIND_KEY, 7, 123456789, 600)
        self.assertEqual(len(p), 600)
        self.assertEqual(ms.parse_payload(p), (ms.KIND_KEY, b"abcdefgh", 7, 123456789))
        self.assertIsNone(ms.parse_payload(b"nope" + bytes(40)))
        # A size under the header still carries the whole header.
        self.assertEqual(len(ms.payload(b"abcdefgh", ms.KIND_AUDIO, 1, 2, 10)), ms.HDR_LEN)

    def test_incoming_layout(self) -> None:
        body = ms.payload(b"12345678", ms.KIND_AUDIO, 3, 99, 160)
        pub = b"urn:key"
        frame = (bytes([1, 0xFF, 0, 0, 0]) + struct.pack(">H", len(pub)) + pub + bytes(32)
                 + struct.pack(">QQQ", 5, 11, 1234) + bytes([0]) + struct.pack(">I", 0) + body)
        f = ms.parse_incoming(frame)
        self.assertEqual((f["publisher"], f["epoch"], f["chunk_seq"], f["source_ts_ms"]), ("urn:key", 5, 11, 1234))
        self.assertEqual(f["payload"], body)
        self.assertIsNone(ms.parse_incoming(frame[:20]))
        self.assertIsNone(ms.parse_incoming(bytes([2]) + frame[1:]))

    def test_mask_is_xor(self) -> None:
        data = bytes(range(256)) * 3
        key = b"\x01\x02\x03\x04"
        masked = ms._mask(data, key)
        self.assertEqual(masked, bytes(c ^ key[i % 4] for i, c in enumerate(data)))
        self.assertEqual(ms._mask(masked, key), data)
        self.assertEqual(ms._mask(b"", key), b"")


class Metrics(unittest.TestCase):
    def test_clean(self) -> None:
        tr = build()
        for media, n in (("audio", 500), ("video", 300)):
            s = stats(tr, media)
            self.assertEqual((s["sent"], s["received"]), (n, n))
            self.assertEqual((s["delivery_pct"], s["on_time_pct"]), (100.0, 100.0))
            self.assertEqual((s["p50_ms"], s["p95_ms"], s["p99_ms"]), (20.0, 20.0, 20.0))
            self.assertEqual((s["freezes"], s["lost_gaps"], s["duplicated"], s["reordered"]), (0, 0, 0, 0))
            self.assertEqual(s["first_frame_ns"], T0 + 20 * 1_000_000)
        self.assertEqual(stats(tr, "video")["keyframes_sent"], 5)
        self.assertEqual(stats(tr, "video")["keyframes_received"], 5)

    def test_five_percent_loss(self) -> None:
        tr = build(drop=lambda m, i, t: i % 20 == 7)
        s = stats(tr, "audio")
        self.assertEqual(s["delivery_pct"], 95.0)
        self.assertEqual(s["on_time_pct"], 95.0)
        self.assertEqual(s["lost_gaps"], 25)
        # A single lost audio frame is a 40 ms gap: no freeze.
        self.assertEqual(s["freezes"], 0)
        v = stats(tr, "video")
        self.assertEqual(v["delivery_pct"], 95.0)
        self.assertEqual(v["freezes"], 0)

    def test_hole_of_1_2_s(self) -> None:
        tr = build(drop=lambda m, i, t: 4.0 <= t < 5.2)
        a = stats(tr, "audio")
        self.assertEqual(a["sent"], 500)
        self.assertEqual(a["received"], 440)
        self.assertEqual(a["freezes"], 1)
        # Last frame before the hole at 3.98 s, the next at 5.20 s.
        self.assertAlmostEqual(a["freeze_ms"], 1220.0, delta=1)
        v = stats(tr, "video")
        self.assertEqual(v["freezes"], 1)
        self.assertAlmostEqual(v["freeze_ms"], 1233.3, delta=1)
        # The mark at the start of the hole.
        tr.mark("hole", T0 + 4 * S)
        ar = tr.around("hole", 4.0, 6.0)
        self.assertAlmostEqual(ar["gap_ms"]["b<-a:audio"], 1220.0, delta=1)
        self.assertEqual(ar["before"]["b<-a:audio"]["delivery_pct"], 100.0)
        self.assertEqual(ar["after"]["b<-a:audio"]["delivery_pct"], 80.0)
        # Buckets [4,5) and [5,6) fall short (0 % and 80 %); from 6 s on all is well.
        self.assertEqual(ar["recovery_s"]["b<-a:audio"], 2.0)
        # The audio frame sent at 3.98 s arrives at the mark (4.00 s): the
        # first frame after it is the one in flight. Video's last frame
        # before the hole (3.967 s) arrived before the mark.
        self.assertEqual(ar["first_frame_ms"]["b<-a:audio"], 0.0)
        self.assertAlmostEqual(ar["first_frame_ms"]["b<-a:video"], 1220.0, delta=1)
        # Before the hole there is no freeze, after it one.
        self.assertEqual(ar["before_total"]["freezes"], 0)
        self.assertEqual(ar["after_total"]["freezes"], 2)

    def test_gap_open_at_the_end(self) -> None:
        tr = build(drop=lambda m, i, t: t >= 6.0)
        tr.mark("cut", T0 + 6 * S)
        ar = tr.around("cut", 2.0, 3.0)
        # The last frame before the cut arrives at the mark itself (5.98 s + 20 ms).
        self.assertAlmostEqual(ar["gap_ms"]["b<-a:audio"], 3000.0, delta=1)
        self.assertIsNone(ar["recovery_s"]["b<-a:audio"])

    def test_reordering(self) -> None:
        def swap(arr):
            arr.sort()
            for k in range(0, len(arr) - 1, 10):
                (a0, k0, i0, t0), (a1, k1, i1, t1) = arr[k], arr[k + 1]
                arr[k], arr[k + 1] = (a0, k1, i1, t1), (a1, k0, i0, t0)
            return arr
        tr = build(order=swap)
        s = stats(tr, "audio")
        self.assertEqual(s["reordered"], 50)
        self.assertEqual(s["delivery_pct"], 100.0)
        self.assertEqual(s["lost_gaps"], 0)

    def test_duplicates(self) -> None:
        tr = build(dup=lambda m, i: i % 50 == 0)
        s = stats(tr, "audio")
        self.assertEqual(s["duplicated"], 10)
        self.assertEqual(s["received"], 500)

    def test_late_frames(self) -> None:
        # Every 10th frame takes 900 ms: delivered, but not on time.
        tr = build(late=lambda m, i, t: 880.0 if i % 10 == 0 else 0.0)
        s = stats(tr, "audio")
        self.assertEqual(s["delivery_pct"], 100.0)
        self.assertEqual(s["on_time_pct"], 90.0)
        self.assertEqual(s["p50_ms"], 20.0)
        self.assertEqual(s["p99_ms"], 900.0)

    def test_joiner_first_frame_and_starts(self) -> None:
        tr = build()
        # c joins at 5 s; a's frames before that are not expected at c.
        tr.tag("c")
        for i in range(250, 500):
            t = T0 + int(i * S / 50)
            if t >= T0 + int(5.3 * S):
                tr.on_got("c", "a", ms.KIND_AUDIO, i, t, t + 15_000_000)
        tr.mark("join", T0 + 5 * S)
        ar = tr.around("join", 5.0, 5.0, starts={"c": T0 + 5 * S})
        self.assertIsNone(ar["before"]["c<-a:audio"]["delivery_pct"])
        self.assertAlmostEqual(ar["first_frame_ms"]["c<-a:audio"], 315.0, delta=1)
        self.assertEqual(ar["after"]["c<-a:audio"]["delivery_pct"], 94.0)


class FakeSock:
    """Stands in for MediaSocket: records sends; can block."""

    def __init__(self, block=lambda n: 0.0) -> None:
        self.n = 0
        self.block = block
        self.closed = threading.Event()

    def send(self, op: int, data: bytes) -> float:
        self.n += 1
        b = self.block(self.n)
        if b:
            time.sleep(b)
        return b

    def recv(self):
        self.closed.wait()
        raise EOFError("closed")

    def close(self) -> None:
        self.closed.set()


class Pacing(unittest.TestCase):
    def test_schedule_holds(self) -> None:
        tr = ms.Trace()
        m = ms.Member(tr, "a", FakeSock(), ms.Shape())
        m.start()
        time.sleep(2.0)
        m.stop()
        sent = {k: len(v) for k, v in tr.sent.items()}
        self.assertAlmostEqual(sent[("a", "audio")], 100, delta=3)
        self.assertAlmostEqual(sent[("a", "video")], 60, delta=3)
        self.assertEqual(m.stats["skipped_late"], 0)
        self.assertLess(m.stats["max_behind_ms"], 40)
        # No drift: the n-th audio frame left at n x 20 ms from the first.
        xs = tr.sent[("a", "audio")]
        drift_ms = ((xs[-1].t - xs[0].t) - (len(xs) - 1) * 20_000_000) / 1e6
        self.assertLess(abs(drift_ms), 25)

    def test_backpressure_is_reported(self) -> None:
        tr = ms.Trace()
        # Every 25th send blocks 150 ms: counted, and the frames that fell
        # more than two intervals behind are skipped.
        m = ms.Member(tr, "a", FakeSock(block=lambda n: 0.15 if n % 25 == 0 else 0.0), ms.Shape())
        m.start()
        time.sleep(2.0)
        m.stop()
        self.assertGreaterEqual(m.stats["backpressured_sends"], 3)
        self.assertGreater(m.stats["skipped_late"], 0)
        self.assertGreaterEqual(m.stats["max_send_block_ms"], 140)


if __name__ == "__main__":
    unittest.main()
