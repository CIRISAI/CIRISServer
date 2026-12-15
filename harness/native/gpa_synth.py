"""Synthetic wire logs and truth with known answers, for testing `gpa.py`.

A small mixnet: clients c0..c{n-1}, relays r<layer><i> dealt into layers. Every
client links to every first-layer relay, each layer's relays to every relay of
the next (unless `relay_links=False`), and every last-layer relay to every
client. A message picks one relay per layer uniformly and waits, per link, for
the next cell (exponential at the cell rate) and, per relay, a mixing delay
Exp(mix_mean).

With no leak every link direction carries 1,532-byte cells (a 1,400 B frame
plus seal and header) on a Poisson schedule at the class rate whatever the
load, and the receiver returns an 83 B proof per cell on the reverse
direction: perfect cover. A leak changes one thing:

    rate_under_load     cell rate x1.3 in every loaded phase
    idle_gap            no cells at all in the idle phase
    regular_saturated   cells at a fixed interval in the saturated phase
    burst               no mixing (0.05 s end to end) and each message (20 KB, ten times the
                        usual) rides the sender's uplink and the receiver's downlink on top of cover
    partial_cover       odd-numbered clients' links carry no cover, only their messages' cells
    biased_relay        r2_0 is chosen twice as often as its layer peers
    intersection        c0 always writes to c1 (30 KB messages); c1's downlink carries c0's cells
                        on top of cover
    size                UDP links; in loaded phases half the cells go out as 1,200 B datagrams

    python3 -m harness.native.gpa_synth sweep [--seeds 100] [--kind link|mesh]   # false alarms on clean traces
    python3 -m harness.native.gpa_synth leaks [--seeds 5]                          # each leak's catching check
"""
from __future__ import annotations

import argparse
import json
import math
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

import numpy as np

from . import gpa

WIRE_CELL = gpa.CELL_BUDGET + 25 + 107   # 1,532 B on the wire per shaped cell
PROOF = 83
T0 = 1_760_000_000.0

LEAKS = ("rate_under_load", "idle_gap", "regular_saturated", "burst", "partial_cover", "biased_relay",
         "intersection", "size")


def synth(leak: Optional[str] = None, seed: int = 0, n_clients: int = 2, rpl: int = 1, layers: int = 3,
          phases: Sequence[Tuple[str, float]] = (("idle", 600.0), ("busy", 600.0), ("saturated", 600.0)),
          cls: str = "server", msg_rate: float = 0.05, sat_mult: float = 3.0, msg_bytes: int = 2000,
          mix_mean: float = 2.0, relay_links: bool = True, split_p: float = 0.1,
          sides: Sequence[str] = ("in", "out")) -> gpa.Trace:
    if leak is not None and leak not in LEAKS:
        raise ValueError(f"unknown leak {leak!r}")
    rng = np.random.default_rng(seed)
    rate = gpa.CLASS_RATE[cls]
    lam = rate / gpa.CELL_BUDGET
    proto = "udp" if leak == "size" else "tcp"
    clients = [f"c{i}" for i in range(n_clients)]
    relays = {l: [f"r{l}_{i}" for i in range(rpl)] for l in range(1, layers + 1)}
    links: List[Tuple[str, str]] = []
    links += [(c, r) for c in clients for r in relays[1]]
    if relay_links:
        for l in range(1, layers):
            links += [(a, b) for a in relays[l] for b in relays[l + 1]]
    links += [(r, c) for r in relays[layers] for c in clients]
    # phase intervals in absolute time
    ph: List[Tuple[str, float, float]] = []
    t = T0
    for name, dur in phases:
        ph.append((name, t, t + dur))
        t += dur
    t_end = t
    truth: List[Dict[str, Any]] = [{"t": a, "ev": "phase", "name": n} for n, a, _ in ph]
    truth.append({"t": t_end, "ev": "phase", "name": "end"})
    for a, b in links:
        truth.append({"t": T0, "ev": "shape", "link": f"{a}>{b}", "class": cls})
    truth.append({"t": T0, "ev": "layers", "layers": [relays[l] for l in range(1, layers + 1)]})

    uncovered = {c for i, c in enumerate(clients) if i % 2 == 1} if leak == "partial_cover" else set()

    # per direction: list of (times, sizes)
    cells: Dict[Tuple[str, str], List[Tuple[np.ndarray, np.ndarray]]] = {}

    def add(a: str, b: str, ts: np.ndarray, n: Any) -> None:
        cells.setdefault((a, b), []).append((np.asarray(ts, float), np.broadcast_to(np.asarray(n, float), np.shape(ts)).copy()))

    def poisson(a: float, b: float, r: float) -> np.ndarray:
        if r <= 0 or b <= a:
            return np.zeros(0)
        k = rng.poisson(r * (b - a))
        return np.sort(rng.uniform(a, b, k))

    for a, b in links:
        for x, y in ((a, b), (b, a)):
            if x in uncovered or y in uncovered:
                continue
            for name, s, e in ph:
                r = lam
                if leak == "rate_under_load" and name != "idle":
                    r = lam * 1.3
                if leak == "idle_gap" and name == "idle":
                    r = 0.0
                if leak == "regular_saturated" and name == "saturated":
                    ts = s + rng.uniform(0, 1 / lam) + np.arange(int((e - s) * lam)) / lam
                    ts = np.sort(ts + rng.normal(0, 0.001, len(ts)))
                    ts = ts[(ts >= s) & (ts < e)]
                else:
                    ts = poisson(s, e, r)
                sz = np.full(len(ts), float(WIRE_CELL))
                if leak == "size" and name != "idle":
                    sz[rng.random(len(ts)) < 0.5] = 1200.0
                add(x, y, ts, sz)

    # messages
    loaded = [(n, s, e) for n, s, e in ph if n != "idle"]
    msgs = []
    mid = 0
    for name, s, e in loaded:
        r = msg_rate * (sat_mult if name == "saturated" else 1.0)
        for ci, c in enumerate(clients):
            for ts in poisson(s, e - 60, r):
                if leak == "intersection" and c == "c0":
                    dst = "c1"
                else:
                    others = [x for x in clients if x != c]
                    dst = others[int(rng.integers(len(others)))]
                path = []
                for l in range(1, layers + 1):
                    w = np.ones(rpl)
                    if leak == "biased_relay" and l == 2:
                        w[0] = 2.0
                    path.append(relays[l][int(rng.choice(rpl, p=w / w.sum()))])
                if leak == "burst":
                    hop_t = list(ts + np.linspace(0.01, 0.04, layers))
                    tr = ts + 0.05
                else:
                    tcur = ts + rng.exponential(1 / lam)
                    hop_t = []
                    for _ in range(layers):
                        hop_t.append(tcur)
                        tcur += rng.exponential(mix_mean) + rng.exponential(1 / lam)
                    tr = tcur
                nb = msg_bytes * (15 if leak == "intersection" and c == "c0" else 10 if leak == "burst" else 1)
                msgs.append((f"m{mid}", c, dst, ts, tr, nb, path, hop_t))
                mid += 1
    for m_id, c, dst, ts, tr, nb, path, hop_t in msgs:
        truth.append({"t": ts, "ev": "send", "id": m_id, "src": c, "dst": dst, "n": nb})
        truth.append({"t": tr, "ev": "recv", "id": m_id, "src": c, "dst": dst, "n": nb})
        for l, (rel, ht) in enumerate(zip(path, hop_t), start=1):
            truth.append({"t": ht, "ev": "hop", "id": m_id, "layer": l, "relay": rel})
        k = math.ceil(nb / gpa.CELL_BUDGET)
        burst = np.arange(k) * 0.001
        up = (c, path[0])
        down = (path[-1], dst)
        if leak == "burst" or c in uncovered:
            add(*up, ts + burst, WIRE_CELL)
        if leak == "burst" or dst in uncovered or (leak == "intersection" and c == "c0"):
            add(*down, tr + burst, WIRE_CELL)
    truth.sort(key=lambda r: r["t"])

    streams: List[gpa.Stream] = []
    for a, b in links:
        fwd = cells.get((a, b), [])
        rev = cells.get((b, a), [])
        for d, mine, theirs in (("fwd", fwd, rev), ("rev", rev, fwd)):
            ts = np.concatenate([x[0] for x in mine]) if mine else np.zeros(0)
            ns = np.concatenate([x[1] for x in mine]) if mine else np.zeros(0)
            pt = np.concatenate([x[0] for x in theirs]) + 0.001 if theirs else np.zeros(0)
            if proto == "tcp" and split_p > 0 and len(ts):
                sp = rng.random(len(ts)) < split_p
                first = np.floor(rng.uniform(500, 1000, int(sp.sum())))
                second = ns[sp] - first
                ns = ns.copy()
                ns[sp] = first
                ts = np.concatenate([ts, ts[sp] + 0.0001])
                ns = np.concatenate([ns, second])
            t_all = np.concatenate([ts, pt])
            n_all = np.concatenate([ns, np.full(len(pt), float(PROOF))])
            for side in sides:
                off = 0.0 if side == "in" else 0.0005
                streams.append(gpa.make_stream(f"{a}>{b}", d, side, a, b, proto, t_all + off, n_all))
    return gpa.Trace(streams, truth)


def write(trace: gpa.Trace, work: Path) -> None:
    """Write a trace as the harness would: wire.jsonl (with a monotonic clock
    offset from the unix one) and truth.jsonl."""
    work = Path(work)
    work.mkdir(parents=True, exist_ok=True)
    recs = []
    for s in trace.streams:
        src, dst = s.link.split(">", 1)
        for t, n in zip(s.t.tolist(), s.n.tolist()):
            recs.append((t, s.link, src, dst, s.dir, s.proto, s.side, int(n)))
    recs.sort()
    with (work / "wire.jsonl").open("w", encoding="utf-8") as f:
        for t, link, src, dst, d, proto, side, n in recs:
            f.write(json.dumps({"t": round(t, 6), "m": round(t - T0 + 1000.0, 6), "link": link, "src": src,
                                "dst": dst, "dir": d, "proto": proto, "side": side, "ev": "data", "n": n}) + "\n")
    with (work / "truth.jsonl").open("w", encoding="utf-8") as f:
        for r in trace.truth:
            f.write(json.dumps(r) + "\n")


# ── standard shapes used by the tests and the sweeps ─────────────────────────

LINK_KW = dict(n_clients=2, rpl=1, msg_rate=0.2)          # 6 links, 12 directions, 30 min
MESH_KW = dict(n_clients=6, rpl=3, relay_links=False, msg_rate=0.05,
               phases=(("idle", 300.0), ("busy", 900.0), ("saturated", 900.0)))
LINK_CHECKS = ("cover_volume", "cover_timing", "cover_rate", "cover_load_predictor", "cover_record_size")
MESH_CHECKS = ("flow_match", "intersection", "anonymity_message", "paths_uniform", "paths_compromise",
               "costs_delivery")

# Which check must catch which leak, and on which shape.
CATCHES = {
    "rate_under_load": ("link", "cover_volume"),
    "idle_gap": ("link", "cover_volume"),
    "regular_saturated": ("link", "cover_timing"),
    "burst": ("mesh", "flow_match"),
    "partial_cover": ("link", "cover_load_predictor"),
    "biased_relay": ("mesh", "paths_uniform"),
    "intersection": ("mesh", "intersection"),
    "size": ("link", "cover_record_size"),
}


def run(kind: str, leak: Optional[str], seed: int, checks: Optional[Sequence[str]] = None) -> Dict[str, Any]:
    kw = LINK_KW if kind == "link" else MESH_KW
    tr = synth(leak, seed, **kw)
    p = gpa.Params(checks=tuple(checks or (LINK_CHECKS if kind == "link" else MESH_CHECKS)))
    return gpa.report_trace(tr, p)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="python3 -m harness.native.gpa_synth")
    ap.add_argument("verb", choices=["sweep", "leaks", "write"])
    ap.add_argument("--seeds", type=int, default=100)
    ap.add_argument("--first-seed", type=int, default=1000)
    ap.add_argument("--kind", choices=["link", "mesh"], default="link")
    ap.add_argument("--leak", default=None)
    ap.add_argument("--work", type=Path)
    a = ap.parse_args(argv)
    if a.verb == "write":
        kw = LINK_KW if a.kind == "link" else MESH_KW
        write(synth(a.leak, a.first_seed, **kw), a.work)
        return 0
    if a.verb == "sweep":
        fails: Dict[str, int] = {}
        insuff: Dict[str, int] = {}
        t0 = time.time()
        for s in range(a.first_seed, a.first_seed + a.seeds):
            rep = run(a.kind, None, s)
            for c, v in rep["summary"].items():
                fails[c] = fails.get(c, 0) + (v["verdict"] == "FAIL")
                insuff[c] = insuff.get(c, 0) + (v["verdict"] == "INSUFFICIENT")
        print(json.dumps({"kind": a.kind, "seeds": a.seeds, "false_alarms": fails, "insufficient": insuff,
                          "secs": round(time.time() - t0, 1)}, indent=1))
        return 0
    out = {}
    for leak, (kind, check) in CATCHES.items():
        caught = 0
        for s in range(a.first_seed, a.first_seed + a.seeds):
            rep = run(kind, leak, s)
            caught += rep["summary"][check]["verdict"] == "FAIL"
        out[leak] = {"check": check, "caught": f"{caught}/{a.seeds}"}
    print(json.dumps(out, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
