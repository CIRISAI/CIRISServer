"""What a global passive adversary learns from a harness run.

The observer sees every link's timing and byte volume and holds no keys. This
module reads the harness's wire log and its ground truth and reports, check by
check, what that observer can tell: whether a shaped link's load can be read
from the wire, whether a sender's flow can be matched to its receiver's,
whether repeated rounds single out a correspondent, how large the sender
anonymity set is, whether onion relays are chosen uniformly, and what the
traffic costs. It is offline and deterministic; it runs no nodes.

    python3 -m harness.native.gpa <work> [--json] [--param k=v ...]
    python3 -m harness.native.gpa export <work> <out.npz> [--bin 0.1]

Inputs (GPA.md has the full contract):

- `<work>/wire.jsonl`, written by `harness/native/wire.py`: one record per
  forwarder event, `{"t","m","link","src","dst","dir","proto","side","ev","n"}`.
  For TCP one record is one recv() chunk, not one packet: windowed byte volume
  and event timing carry the decisions; per-record size is a secondary signal.
- `<work>/truth.jsonl`, written by `harness/native/truth.py`: sends, receipts,
  phase marks, onion hops, the shaping class of each link, analysis parameters.

Every check returns, per scope, its statistic, its threshold, a verdict
(PASS, FAIL, INSUFFICIENT, INFO or N/A), its sample size, what the sample could
have detected, and one sentence saying what the result means. A check with too
little data says INSUFFICIENT, never PASS. Each check holds its own false-alarm
rate at `alpha` (default 0.01) per run by a Bonferroni split over all the tests
it makes, so a clean run fails a given check about once in a hundred runs at
most; GPA.md gives the rates measured on synthetic clean traces.

numpy and scipy are imported here and only here; the rest of the harness is
standard library.
"""
from __future__ import annotations

import argparse
import json
import math
import sys
import warnings
from dataclasses import asdict, dataclass, field, fields
from itertools import combinations
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

import numpy as np
from scipy import stats

# ── constants from the edge design (docs/LINK_SHAPING_COST.md) ────────────────

CELL_BUDGET = 1400  # frame-budget bytes per shaped cell
CLASS_RATE = {  # frame-budget bytes per second, each way
    "server": 7000.0,
    "home": 2800.0,
    "phone-wifi": 1400.0,
    "phone-cellular": 350.0,
    "seat": 33000.0,
}
# On the wire a 1,400 B frame also carries the E1 seal (25 B) and the transport
# header (107 B); the receiver returns an 83 B proof on the reverse direction.
# With both directions at one rate each direction carries (1400+25+107+83)/1400
# of the budget: about 15 % over.
DEFAULT_OVERHEAD = (CELL_BUDGET + 25 + 107 + 83) / CELL_BUDGET

VERDICT_ORDER = {"FAIL": 4, "INSUFFICIENT": 3, "PASS": 2, "INFO": 1, "N/A": 0}

CHECKS = (
    "cover_volume", "cover_timing", "cover_rate", "cover_load_predictor", "cover_record_size",
    "flow_match", "intersection", "anonymity_message", "anonymity_client",
    "paths_uniform", "paths_compromise", "costs_latency", "costs_overhead", "costs_delivery",
)


@dataclass
class Params:
    """Every threshold the checks use. GPA.md says why each default is what it is."""

    sender_side: str = "in"          # wire side the observer reads beside a sender
    receiver_side: str = "out"       # wire side the observer reads beside a receiver
    alpha: float = 0.01              # family-wise false-alarm rate per check per run
    power: float = 0.8               # power used when stating what a sample could detect
    settle_s: float = 5.0            # seconds dropped at the start of each phase (queues drain)
    windows_s: Tuple[float, ...] = (1.0, 5.0, 30.0)
    min_windows: int = 10
    vol_effect: float = 0.05         # a mean-volume difference must exceed this (relative) to fail
    vol_mdd_max: float = 0.15        # a pass needs the sample to detect a difference this small
    ks_dmin: float = 0.10            # a KS distance between phases' window volumes must exceed this to fail
    coalesce_s: float = 0.005        # records closer than this are one event (TCP chunking)
    gap_dmin: float = 0.05           # KS distance on gaps that counts as a departure
    min_gaps: int = 50
    overhead: float = DEFAULT_OVERHEAD
    rate_tol: float = 0.15           # measured/expected byte rate must lie within 1 +- this
    lp_cells_per_window: float = 5.0
    lp_folds: int = 2                # two time halves, each tested by a model trained on the other
    lp_effect: float = 0.05          # balanced accuracy must exceed 0.5 + this to fail
    lp_target: float = 0.60          # a pass needs the sample to detect this balanced accuracy
    size_vmin: float = 0.10          # Cramer's V between phases' record sizes that counts
    flow_bin_s: float = 1.0          # one observation of a flow = one bin of this width
    flow_obs: Tuple[int, ...] = (10, 30, 100, 300)
    flow_fprs: Tuple[float, ...] = (0.1, 0.01)
    flow_max_lag_s: Optional[float] = None   # None: the 95th percentile of true delays
    flow_rank_effect: float = 0.10   # mean normalised rank must sit this far below 0.5 to fail
    flow_rate_effect: float = 0.10   # TPR must exceed FPR by this to fail
    flow_min_pos: int = 10
    round_s: float = 10.0
    intersect_min_rounds: int = 20
    min_entropy_bits: float = 1.0
    compromised: Any = None          # relay names (list) or a fraction of relays; None: 1/3
    compromise_ratio: float = 1.5
    path_share_effect: float = 0.25  # a relay's share must deviate this much (relative) to fail
    min_delivery: float = 0.95
    min_messages: int = 20
    checks: Optional[Tuple[str, ...]] = None

    @classmethod
    def from_overrides(cls, kv: Dict[str, Any]) -> "Params":
        p = cls()
        types = {f.name: f.type for f in fields(cls)}
        for k, v in kv.items():
            if k not in types:
                raise ValueError(f"unknown parameter {k!r}")
            if isinstance(v, str):
                try:
                    v = json.loads(v)
                except json.JSONDecodeError:
                    pass
            if isinstance(v, list) and k != "compromised":
                v = tuple(v)
            setattr(p, k, v)
        return p


# ── the trace ────────────────────────────────────────────────────────────────


@dataclass
class Stream:
    """One link direction as seen at one side of the forwarder."""

    link: str
    dir: str
    side: str
    sender: str
    receiver: str
    proto: str
    t: np.ndarray       # seconds, sorted
    n: np.ndarray       # bytes per record
    _cs: Optional[np.ndarray] = field(default=None, repr=False)

    @property
    def key(self) -> str:
        return f"{self.link}:{self.dir}"

    @property
    def cumsum(self) -> np.ndarray:
        if self._cs is None:
            self._cs = np.concatenate([[0.0], np.cumsum(self.n, dtype=float)])
        return self._cs


@dataclass
class Trace:
    streams: List[Stream]
    truth: List[Dict[str, Any]]
    drops: int = 0
    lost: int = 0
    opens: int = 0

    def span(self) -> Tuple[float, float]:
        lo, hi = math.inf, -math.inf
        for s in self.streams:
            if len(s.t):
                lo, hi = min(lo, float(s.t[0])), max(hi, float(s.t[-1]))
        for r in self.truth:
            if "t" in r:
                lo, hi = min(lo, float(r["t"])), max(hi, float(r["t"]))
        return (lo, hi) if lo <= hi else (0.0, 0.0)


def make_stream(link: str, dir_: str, side: str, src: str, dst: str, proto: str,
                t: Iterable[float], n: Iterable[float]) -> Stream:
    t = np.asarray(t, dtype=float)
    n = np.asarray(n, dtype=float)
    o = np.argsort(t, kind="stable")
    sender, receiver = (src, dst) if dir_ == "fwd" else (dst, src)
    return Stream(link, dir_, side, sender, receiver, proto, t[o], n[o])


def load(work: Path) -> Trace:
    """Read `<work>/wire.jsonl` and `<work>/truth.jsonl`. Wire times are the
    record's monotonic `m` shifted onto the unix clock by the median of
    `t - m`, so gaps do not jump with the wall clock and windows line up with
    the truth's unix times."""
    work = Path(work)
    groups: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    offsets: List[float] = []
    drops = lost = opens = 0
    wire = work / "wire.jsonl"
    if wire.exists():
        with wire.open(encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    r = json.loads(line)
                except json.JSONDecodeError:
                    continue
                ev = r.get("ev", "data")
                if ev == "drop":
                    drops += 1
                if ev == "lost":
                    lost += 1
                if ev == "open":
                    opens += 1
                if ev != "data":
                    continue
                key = (r["link"], r.get("dir", "fwd"), r.get("side", "in"))
                g = groups.get(key)
                if g is None:
                    g = groups[key] = {"src": r.get("src", ""), "dst": r.get("dst", ""),
                                       "proto": r.get("proto", "tcp"), "t": [], "m": [], "n": []}
                t = float(r.get("t", r.get("m", 0.0)))
                m = float(r["m"]) if "m" in r else None
                g["t"].append(t)
                g["m"].append(m)
                g["n"].append(float(r.get("n", 0)))
                if m is not None and len(offsets) < 20000:
                    offsets.append(t - m)
    off = float(np.median(offsets)) if offsets else None
    streams = []
    for (link, d, side), g in groups.items():
        if off is not None and all(m is not None for m in g["m"]):
            ts = [m + off for m in g["m"]]
        else:
            ts = g["t"]
        streams.append(make_stream(link, d, side, g["src"], g["dst"], g["proto"], ts, g["n"]))
    truth: List[Dict[str, Any]] = []
    tp = work / "truth.jsonl"
    if tp.exists():
        with tp.open(encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        truth.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
    streams.sort(key=lambda s: (s.link, s.dir, s.side))
    return Trace(streams, truth, drops, lost, opens)


# ── truth helpers ────────────────────────────────────────────────────────────


def phases(trace: Trace) -> List[Tuple[str, float, float]]:
    """(name, start, end) per phase mark; a phase lasts until the next mark, a
    mark named `end` closes the last one, else the trace's last event does."""
    marks = sorted((float(r["t"]), str(r["name"])) for r in trace.truth if r.get("ev") == "phase")
    _, hi = trace.span()
    out = []
    for i, (t, name) in enumerate(marks):
        end = marks[i + 1][0] if i + 1 < len(marks) else hi
        if name != "end" and end > t:
            out.append((name, t, end))
    return out


def phase_intervals(ph: List[Tuple[str, float, float]], name: str, settle: float) -> List[Tuple[float, float]]:
    return [(a + settle, b) for n, a, b in ph if n == name and b > a + settle]


def shapes(trace: Trace) -> Dict[str, Dict[str, Any]]:
    """link -> {"class", "rate"} from `shape` records."""
    out = {}
    for r in trace.truth:
        if r.get("ev") == "shape" and r.get("link"):
            rate = r.get("rate")
            if rate is None:
                rate = CLASS_RATE.get(str(r.get("class", "")))
            out[r["link"]] = {"class": r.get("class"), "rate": None if rate is None else float(rate)}
    return out


def truth_params(trace: Trace) -> Dict[str, Any]:
    return {r["name"]: r.get("value") for r in trace.truth if r.get("ev") == "param" and "name" in r}


@dataclass
class Message:
    id: str
    src: str
    dst: str           # the node that received it
    ts: float
    tr: float
    n: float


def messages(trace: Trace) -> Tuple[Dict[str, Dict[str, Any]], List[Message]]:
    """(sends by id, deliveries). A delivery is a `recv` whose id has a `send`."""
    sends: Dict[str, Dict[str, Any]] = {}
    for r in trace.truth:
        if r.get("ev") == "send" and "id" in r and str(r["id"]) not in sends:
            sends[str(r["id"])] = r
    out = []
    for r in trace.truth:
        if r.get("ev") == "recv" and str(r.get("id")) in sends:
            s = sends[str(r["id"])]
            out.append(Message(str(r["id"]), str(s.get("src")), str(r.get("dst")), float(s["t"]), float(r["t"]),
                               float(r.get("n", s.get("n", 0)) or 0)))
    out.sort(key=lambda m: m.tr)
    return sends, out


# ── small statistics ─────────────────────────────────────────────────────────


def _z(p: float) -> float:
    """Upper-tail standard normal quantile."""
    return float(stats.norm.isf(min(max(p, 1e-300), 0.5)))


def wilson(k: int, n: int, z: float = 1.96) -> Tuple[float, float]:
    if n <= 0:
        return (0.0, 1.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def _welch(a: np.ndarray, b: np.ndarray) -> float:
    va, vb = a.var(ddof=1), b.var(ddof=1)
    if va + vb == 0:
        return 0.0 if a.mean() != b.mean() else 1.0
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", RuntimeWarning)
        p = float(stats.ttest_ind(a, b, equal_var=False).pvalue)
    return 1.0 if math.isnan(p) else p


def _ks2(a: np.ndarray, b: np.ndarray) -> Tuple[float, float]:
    # the exact method is slow at harness sizes and adds nothing past a few hundred points
    r = stats.ks_2samp(a, b, method="exact" if max(len(a), len(b)) <= 200 else "asymp")
    return float(r.statistic), float(r.pvalue)


def _ks_dcrit(alpha: float, n1: int, n2: Optional[int] = None) -> float:
    """Asymptotic KS distance that is significant at `alpha` (two-sided)."""
    c = math.sqrt(-0.5 * math.log(alpha / 2))
    if n2 is None:
        return c / math.sqrt(max(n1, 1))
    return c * math.sqrt((n1 + n2) / max(n1 * n2, 1))


def _windows(s: Stream, intervals: Sequence[Tuple[float, float]], w: float) -> Tuple[np.ndarray, np.ndarray]:
    """Bytes and record counts per window of width `w` lying wholly inside an interval."""
    B, C = [], []
    for a, b in intervals:
        k = int((b - a) // w)
        if k <= 0:
            continue
        edges = a + w * np.arange(k + 1)
        lo = np.searchsorted(s.t, edges)
        B.append(s.cumsum[lo[1:]] - s.cumsum[lo[:-1]])
        C.append(lo[1:] - lo[:-1])
    if not B:
        return np.zeros(0), np.zeros(0)
    return np.concatenate(B), np.concatenate(C).astype(float)


def _gaps(s: Stream, intervals: Sequence[Tuple[float, float]], c: float) -> np.ndarray:
    """Gaps longer than `c` between consecutive records inside the intervals,
    less `c`. Records closer than `c` are one event (a TCP chunking split); for
    a Poisson process the kept gaps minus `c` are again exponential at the same
    rate (memorylessness), so the coalescing costs no bias."""
    out = []
    for a, b in intervals:
        lo, hi = np.searchsorted(s.t, [a, b])
        g = np.diff(s.t[lo:hi])
        out.append(g[g > c] - c)
    return np.concatenate(out) if out else np.zeros(0)


def _result(check: str, scope: str, verdict: str, means: str, statistic: Dict[str, Any],
            threshold: Dict[str, Any], n: Any, detectable: Any = None, secondary: bool = False,
            **extra: Any) -> Dict[str, Any]:
    r = {"check": check, "scope": scope, "verdict": verdict, "means": means, "statistic": statistic,
         "threshold": threshold, "n": n, "detectable": detectable}
    if secondary:
        r["secondary"] = True
    r.update(extra)
    return r


def _r(x: Any, d: int = 4) -> Any:
    if isinstance(x, (float, np.floating)):
        x = float(x)
        if math.isnan(x) or math.isinf(x):
            return None
        return round(x, d) if abs(x) >= 1e-3 or x == 0 else float(f"{x:.3g}")
    if isinstance(x, (np.integer,)):
        return int(x)
    return x


def _data_streams(trace: Trace, side: str) -> List[Stream]:
    got = [s for s in trace.streams if s.side == side and len(s.t)]
    if not got:
        sides = sorted({s.side for s in trace.streams})
        if sides:
            got = [s for s in trace.streams if s.side == sides[0] and len(s.t)]
    return got


def _phase_names(ph: List[Tuple[str, float, float]]) -> List[str]:
    seen: List[str] = []
    for n, _, _ in ph:
        if n not in seen:
            seen.append(n)
    return seen


def _loaded(name: str) -> bool:
    return name != "idle"


# ── cover checks ─────────────────────────────────────────────────────────────


def check_cover_volume(trace: Trace, p: Params) -> List[Dict[str, Any]]:
    """Bytes per window, phase against phase, per link direction."""
    ph = phases(trace)
    names = _phase_names(ph)
    if len(names) < 2:
        return [_result("cover_volume", "*", "N/A", "the truth has fewer than two phases, so there is "
                        "no idle-versus-load comparison to make", {}, {}, 0)]
    raw = []
    m = 0
    for s in _data_streams(trace, p.sender_side):
        for a, b in combinations(names, 2):
            ia, ib = phase_intervals(ph, a, p.settle_s), phase_intervals(ph, b, p.settle_s)
            xa, _ = _windows(s, ia, p.windows_s[0])
            xb, _ = _windows(s, ib, p.windows_s[0])
            if len(xa) < p.min_windows or len(xb) < p.min_windows:
                raw.append((s, a, b, None))
                continue
            ks = []
            for w in p.windows_s:
                wa, _ = _windows(s, ia, w)
                wb, _ = _windows(s, ib, w)
                if len(wa) >= p.min_windows and len(wb) >= p.min_windows:
                    d, pv = _ks2(wa, wb)
                    ks.append((w, d, pv, len(wa), len(wb)))
            raw.append((s, a, b, (xa, xb, _welch(xa, xb), ks)))
            m += 1 + len(ks)
    at = p.alpha / max(m, 1)
    zt = _z(at / 2) + _z(1 - p.power)
    out = []
    for s, a, b, got in raw:
        scope = f"{s.key} {a}~{b}"
        if got is None:
            out.append(_result("cover_volume", scope, "INSUFFICIENT",
                               f"fewer than {p.min_windows} one-second windows in {a} or {b} on this link "
                               "direction: no comparison", {}, {}, 0))
            continue
        xa, xb, pw, ks = got
        ma, mb = float(xa.mean()), float(xb.mean())
        ref = max(ma, mb)
        rel = abs(mb - ma) / ref if ref > 0 else 0.0
        se = math.sqrt(xa.var(ddof=1) / len(xa) + xb.var(ddof=1) / len(xb))
        mdd = zt * se / ref if ref > 0 else math.inf
        mean_fail = pw < at and rel > p.vol_effect
        ks_fail = [k for k in ks if k[2] < at and k[1] > p.ks_dmin]
        stat = {"mean_bytes_per_s": {a: _r(ma, 1), b: _r(mb, 1)}, "rel_diff": _r(rel), "welch_p": _r(pw),
                "ks": [{"window_s": w, "D": _r(d), "p": _r(pv), "n": [na, nb]} for w, d, pv, na, nb in ks]}
        thr = {"alpha_per_test": _r(at), "rel_diff_over": p.vol_effect, "ks_D_over": p.ks_dmin,
               "pass_needs_mdd_at_most": p.vol_mdd_max}
        n = {a: len(xa), b: len(xb)}
        det = {"min_detectable_rel_diff": _r(mdd)}
        if mean_fail or ks_fail:
            what = []
            if mean_fail:
                what.append(f"the mean volume differs by {rel:.1%} (p={pw:.2g})")
            for w, d, pv, _, _ in ks_fail:
                what.append(f"the {w:g} s window distribution differs (KS D={d:.3f}, p={pv:.2g})")
            out.append(_result("cover_volume", scope, "FAIL",
                               f"an observer can tell {a} from {b} on this link by its byte volume: "
                               + "; ".join(what), stat, thr, n, det))
        elif mdd > p.vol_mdd_max:
            out.append(_result("cover_volume", scope, "INSUFFICIENT",
                               f"no difference seen, but the sample could only have detected a {mdd:.1%} change "
                               f"in volume (a pass needs {p.vol_mdd_max:.0%}): run the phases longer", stat, thr, n,
                               det))
        else:
            out.append(_result("cover_volume", scope, "PASS",
                               f"{a} and {b} carry the same byte volume on this link within {mdd:.1%} "
                               "(the smallest change this sample could detect)", stat, thr, n, det))
    return out


def check_cover_timing(trace: Trace, p: Params) -> List[Dict[str, Any]]:
    """Gaps between events against the exponential, and phase against phase."""
    ph = phases(trace)
    names = _phase_names(ph) or ["all"]
    sh = shapes(trace)
    lo, hi = trace.span()
    raw = []
    m = 0
    for s in _data_streams(trace, p.sender_side):
        per = {}
        for name in names:
            iv = phase_intervals(ph, name, p.settle_s) if ph else [(lo, hi)]
            per[name] = _gaps(s, iv, p.coalesce_s)
        tests = []
        for name, g in per.items():
            if len(g) >= p.min_gaps:
                tests.append(("fit", name))
        for a, b in combinations(names, 2):
            if len(per[a]) >= p.min_gaps and len(per[b]) >= p.min_gaps:
                tests.append(("pair", (a, b)))
        m += len(tests)
        raw.append((s, per))
    at = p.alpha / max(m, 1)
    out = []
    for s, per in raw:
        rate = (sh.get(s.link) or {}).get("rate")
        lam0 = rate / CELL_BUDGET if rate else None
        stat: Dict[str, Any] = {"phases": {}, "pairs": []}
        fails, short = [], []
        for name, g in per.items():
            if len(g) < p.min_gaps:
                short.append(name)
                stat["phases"][name] = {"gaps": int(len(g))}
                continue
            lam = 1.0 / float(g.mean())
            d, pv = (float(x) for x in stats.kstest(g, "expon", args=(0, 1 / lam)))
            cv = float(g.std(ddof=1) / g.mean())
            e: Dict[str, Any] = {"gaps": int(len(g)), "event_rate_per_s": _r(lam), "cv": _r(cv), "ks_fit_D": _r(d),
                                 "ks_fit_p": _r(pv), "detectable_D": _r(_ks_dcrit(at, len(g)))}
            if lam0:
                d0, p0 = (float(x) for x in stats.kstest(g, "expon", args=(0, 1 / lam0)))
                e.update({"nominal_cells_per_s": _r(lam0), "ks_nominal_D": _r(d0), "ks_nominal_p": _r(p0),
                          "note": "the nominal fit is informational: proofs and chunking add events"})
            stat["phases"][name] = e
            if pv < at and d > p.gap_dmin:
                fails.append(f"{name} gaps are not exponential (KS D={d:.3f}, CV={cv:.2f})")
        for a, b in combinations(per, 2):
            ga, gb = per[a], per[b]
            if len(ga) < p.min_gaps or len(gb) < p.min_gaps:
                continue
            d, pv = _ks2(ga, gb)
            stat["pairs"].append({"pair": f"{a}~{b}", "D": _r(d), "p": _r(pv),
                                  "detectable_D": _r(_ks_dcrit(at, len(ga), len(gb)))})
            if pv < at and d > p.gap_dmin:
                fails.append(f"{a} and {b} gap distributions differ (KS D={d:.3f})")
        thr = {"alpha_per_test": _r(at), "D_over": p.gap_dmin, "coalesce_s": p.coalesce_s, "min_gaps": p.min_gaps}
        n = {k: int(len(v)) for k, v in per.items()}
        if fails:
            out.append(_result("cover_timing", s.key, "FAIL", "the event timing on this link departs from a "
                               "Poisson schedule an observer cannot read: " + "; ".join(fails), stat, thr, n))
        elif short:
            out.append(_result("cover_timing", s.key, "INSUFFICIENT",
                               f"fewer than {p.min_gaps} gaps in {', '.join(short)}: timing not judged there",
                               stat, thr, n))
        else:
            out.append(_result("cover_timing", s.key, "PASS", "gaps fit an exponential in every phase and do not "
                               "differ between phases", stat, thr, n))
    return out


def check_cover_rate(trace: Trace, p: Params) -> List[Dict[str, Any]]:
    """Measured byte rate against class rate x overhead, per phase."""
    sh = shapes(trace)
    if not sh:
        return [_result("cover_rate", "*", "N/A", "no link has a declared shaping class (truth `shape` records), "
                        "so there is no expected rate to compare with", {}, {}, 0)]
    ph = phases(trace)
    names = _phase_names(ph) or ["all"]
    lo, hi = trace.span()
    raw = []
    for s in _data_streams(trace, p.sender_side):
        rate = (sh.get(s.link) or {}).get("rate")
        if not rate:
            continue
        for name in names:
            iv = phase_intervals(ph, name, p.settle_s) if ph else [(lo, hi)]
            x, _ = _windows(s, iv, 1.0)
            raw.append((s, name, rate, x))
    if not raw:
        return [_result("cover_rate", "*", "N/A", "no stream lies on a link with a declared class", {}, {}, 0)]
    at = p.alpha / len(raw)
    z = _z(at / 2)
    out = []
    for s, name, rate, x in raw:
        scope = f"{s.key} {name}"
        exp = rate * p.overhead
        if len(x) < p.min_windows:
            out.append(_result("cover_rate", scope, "INSUFFICIENT", f"fewer than {p.min_windows} seconds of {name}",
                               {}, {}, int(len(x))))
            continue
        ratio = float(x.mean()) / exp
        se = float(x.std(ddof=1) / math.sqrt(len(x))) / exp
        ci = (ratio - z * se, ratio + z * se)
        stat = {"bytes_per_s": _r(float(x.mean()), 1), "expected": _r(exp, 1), "ratio": _r(ratio),
                "ci": [_r(ci[0]), _r(ci[1])]}
        thr = {"ratio_within": [1 - p.rate_tol, 1 + p.rate_tol], "class_rate": rate, "overhead": _r(p.overhead)}
        if ci[0] > 1 + p.rate_tol or ci[1] < 1 - p.rate_tol:
            out.append(_result("cover_rate", scope, "FAIL", f"the link runs at {ratio:.2f} of its class rate "
                               f"with overhead in {name}, outside 1 +- {p.rate_tol}", stat, thr, int(len(x))))
        elif ci[0] >= 1 - p.rate_tol and ci[1] <= 1 + p.rate_tol:
            out.append(_result("cover_rate", scope, "PASS", f"the link runs at its class rate ({ratio:.2f} of "
                               "expected) in " + name, stat, thr, int(len(x))))
        else:
            out.append(_result("cover_rate", scope, "INSUFFICIENT", f"the rate's interval {ci[0]:.2f}-{ci[1]:.2f} "
                               "straddles the tolerance: run longer", stat, thr, int(len(x))))
    return out


def _window_features(s: Stream, intervals: Sequence[Tuple[float, float]], w: float, c: float) -> np.ndarray:
    """Per window: bytes, records, events (coalesced), mean gap, gap sd, max gap, mean record size, max record size."""
    rows = []
    for a, b in intervals:
        k = int((b - a) // w)
        if k <= 0:
            continue
        lo, hi = np.searchsorted(s.t, [a, a + k * w])
        t, n = s.t[lo:hi], s.n[lo:hi]
        widx = ((t - a) // w).astype(int).clip(0, k - 1)
        nbytes = np.bincount(widx, weights=n, minlength=k)
        nrec = np.bincount(widx, minlength=k).astype(float)
        g = np.diff(t)
        same = widx[1:] == widx[:-1]
        newev = np.concatenate([[True], ~(same & (g <= c))]) if len(t) else np.zeros(0, bool)
        nev = np.bincount(widx[newev], minlength=k).astype(float)
        gi = widx[1:][same]
        gv = g[same]
        gs = np.bincount(gi, weights=gv, minlength=k)
        gss = np.bincount(gi, weights=gv * gv, minlength=k)
        gn = np.bincount(gi, minlength=k).astype(float)
        mg = np.where(gn > 0, gs / np.maximum(gn, 1), w)
        sd = np.sqrt(np.maximum(np.where(gn > 0, gss / np.maximum(gn, 1), 0) - np.where(gn > 0, mg, 0) ** 2, 0))
        mx = np.full(k, 0.0)
        if len(gv):
            np.maximum.at(mx, gi, gv)
        mx = np.where(gn > 0, mx, w)
        mrec = np.where(nrec > 0, nbytes / np.maximum(nrec, 1), 0)
        xrec = np.zeros(k)
        if len(n):
            np.maximum.at(xrec, widx, n)
        rows.append(np.column_stack([nbytes, nrec, nev, mg, sd, mx, mrec, xrec]))
    return np.vstack(rows) if rows else np.zeros((0, 8))


def _logreg(X: np.ndarray, y: np.ndarray, Xt: np.ndarray, lam: float = 1e-2) -> np.ndarray:
    mu, sd = X.mean(0), X.std(0)
    sd[sd == 0] = 1
    Xb = np.hstack([(X - mu) / sd, np.ones((len(X), 1))])
    Tb = np.hstack([(Xt - mu) / sd, np.ones((len(Xt), 1))])
    w = np.where(y == 1, 0.5 / max(y.sum(), 1), 0.5 / max((1 - y).sum(), 1))
    beta = np.zeros(Xb.shape[1])
    for _ in range(30):
        pr = 1 / (1 + np.exp(-np.clip(Xb @ beta, -30, 30)))
        g = Xb.T @ (w * (pr - y)) + lam * beta
        H = Xb.T @ (Xb * (w * pr * (1 - pr))[:, None]) + lam * np.eye(len(beta))
        step = np.linalg.solve(H, g)
        beta -= step
        if np.abs(step).max() < 1e-8:
            break
    return (Tb @ beta > 0).astype(int)


def _threshold(X: np.ndarray, y: np.ndarray, Xt: np.ndarray) -> np.ndarray:
    """The single feature and threshold with the best balanced accuracy on the training fold."""
    n1, n0 = max(y.sum(), 1), max((1 - y).sum(), 1)
    best = (0.5, 0, math.inf, 1)
    for j in range(X.shape[1]):
        o = np.argsort(X[:, j], kind="stable")
        v, yy = X[o, j], y[o]
        below1 = np.cumsum(yy)          # positives at or below position i
        below0 = np.cumsum(1 - yy)
        cut = np.nonzero(np.diff(v) > 0)[0]
        if len(cut) == 0:
            continue
        # predict 1 above the threshold: TPR = (n1 - below1)/n1, TNR = below0/n0
        bacc = 0.5 * ((n1 - below1[cut]) / n1 + below0[cut] / n0)
        for sign, b in ((1, bacc), (-1, 1 - bacc)):
            i = int(np.argmax(b))
            if b[i] > best[0]:
                best = (float(b[i]), j, float((v[cut[i]] + v[cut[i] + 1]) / 2), sign)
    _, j, thr, sign = best
    if not math.isfinite(thr):
        return np.zeros(len(Xt), dtype=int)
    above = Xt[:, j] > thr
    return (above if sign == 1 else ~above).astype(int)


def _blocked_cv(X: np.ndarray, y: np.ndarray, k: int, fit) -> np.ndarray:
    """Predictions from k-fold CV with contiguous time blocks per class, so no
    fold trains on the windows beside the ones it tests.

    The test uses k=2. Under the null each fold's accuracy is binomial around
    0.5 given its model, but the folds' models share training data, and with
    k=5 the pooled accuracy was measured overdispersed (sd 0.022 against a
    binomial 0.018 on shuffled windows), which made the test fire about one
    clean run in six. With k=2 the variance of the average of the two halves is
    at most one half's binomial variance (Cauchy-Schwarz), and that bound is
    what the p-value uses (measured sd 0.013-0.015 against the bound 0.018)."""
    pred = np.zeros(len(y), dtype=int)
    folds = np.zeros(len(y), dtype=int)
    for cls in (0, 1):
        idx = np.nonzero(y == cls)[0]
        folds[idx] = (np.arange(len(idx)) * k) // max(len(idx), 1)
    for f in range(k):
        te = folds == f
        tr = ~te
        if te.sum() == 0 or len(np.unique(y[tr])) < 2:
            continue
        pred[te] = fit(X[tr], y[tr], X[te])
    return pred


def check_cover_load_predictor(trace: Trace, p: Params) -> List[Dict[str, Any]]:
    """Can a simple classifier tell idle windows from loaded ones on this link?"""
    ph = phases(trace)
    names = _phase_names(ph)
    if "idle" not in names or not any(_loaded(n) for n in names):
        return [_result("cover_load_predictor", "*", "N/A", "the truth has no idle phase and loaded phase to "
                        "label windows with", {}, {}, 0)]
    sh = shapes(trace)
    raw = []
    for s in _data_streams(trace, p.sender_side):
        rate = (sh.get(s.link) or {}).get("rate")
        if rate:
            lam = rate / CELL_BUDGET
        else:
            iv_all = [(a, b) for _, a, b in ph]
            dur = sum(b - a for a, b in iv_all)
            cnt = sum(int(np.searchsorted(s.t, b) - np.searchsorted(s.t, a)) for a, b in iv_all)
            lam = cnt / dur if dur > 0 else 0
        w = max(1.0, round(2 * p.lp_cells_per_window / lam) / 2) if lam > 0 else 10.0
        X0 = _window_features(s, phase_intervals(ph, "idle", p.settle_s), w, p.coalesce_s)
        X1 = np.vstack([_window_features(s, phase_intervals(ph, n, p.settle_s), w, p.coalesce_s)
                        for n in names if _loaded(n)] or [np.zeros((0, 8))])
        raw.append((s, w, X0, X1))
    at = p.alpha / max(2 * len(raw), 1)
    zt = _z(at) + _z(1 - p.power)
    out = []
    for s, w, X0, X1 in raw:
        n0, n1 = len(X0), len(X1)
        thr = {"alpha_per_test": _r(at), "bacc_over": 0.5 + p.lp_effect, "pass_needs_detectable_bacc": p.lp_target}
        if n0 < 2 * p.lp_folds or n1 < 2 * p.lp_folds:
            out.append(_result("cover_load_predictor", s.key, "INSUFFICIENT",
                               "too few windows in idle or under load to train and test", {"window_s": w}, thr,
                               {"idle": n0, "loaded": n1}))
            continue
        X = np.vstack([X0, X1])
        y = np.concatenate([np.zeros(n0, int), np.ones(n1, int)])
        # the null standard error of the average of the fold accuracies, bounded by one fold's
        fold = max(p.lp_folds, 1)
        se0 = 0.5 * math.sqrt(0.25 * fold / n0 + 0.25 * fold / n1)
        det = 0.5 + zt * se0
        res = {}
        for nm, fit in (("logistic", _logreg), ("threshold", _threshold)):
            pr = _blocked_cv(X, y, p.lp_folds, fit)
            a0 = float((pr[y == 0] == 0).mean())
            a1 = float((pr[y == 1] == 1).mean())
            bacc = 0.5 * (a0 + a1)
            se = 0.5 * math.sqrt(fold * a0 * (1 - a0) / n0 + fold * a1 * (1 - a1) / n1)
            pv = float(stats.norm.sf((bacc - 0.5) / se0))
            res[nm] = {"balanced_accuracy": _r(bacc), "ci95": [_r(bacc - 1.96 * se), _r(bacc + 1.96 * se)],
                       "p_vs_chance": _r(pv)}
        stat = {"window_s": w, **res}
        n = {"idle": n0, "loaded": n1}
        dt = {"detectable_bacc": _r(det)}
        worst = max(res.values(), key=lambda r: r["balanced_accuracy"])
        failing = [k for k, r in res.items() if r["p_vs_chance"] < at and r["balanced_accuracy"] >= 0.5 + p.lp_effect]
        if failing:
            out.append(_result("cover_load_predictor", s.key, "FAIL",
                               f"a {failing[0]} classifier tells loaded windows from idle ones on this link with "
                               f"balanced accuracy {res[failing[0]]['balanced_accuracy']:.2f}: its load can be "
                               "read from the wire", stat, thr, n, dt))
        elif det > p.lp_target:
            out.append(_result("cover_load_predictor", s.key, "INSUFFICIENT",
                               f"best accuracy {worst['balanced_accuracy']:.2f}, but the sample could only detect "
                               f"{det:.2f} (a pass needs {p.lp_target}): run the phases longer", stat, thr, n, dt))
        else:
            out.append(_result("cover_load_predictor", s.key, "PASS",
                               f"no classifier beats chance on this link (best {worst['balanced_accuracy']:.2f}; "
                               f"{det:.2f} would have been detected)", stat, thr, n, dt))
    return out


def check_cover_record_size(trace: Trace, p: Params) -> List[Dict[str, Any]]:
    """Record sizes, idle against loaded. Secondary for TCP: a record is a recv() chunk."""
    ph = phases(trace)
    names = _phase_names(ph)
    if "idle" not in names or not any(_loaded(n) for n in names):
        return [_result("cover_record_size", "*", "N/A", "no idle and loaded phases to compare", {}, {}, 0)]
    raw = []
    for s in _data_streams(trace, p.sender_side):
        def sizes(nm_list):
            parts = []
            for nm in nm_list:
                for a, b in phase_intervals(ph, nm, p.settle_s):
                    lo, hi = np.searchsorted(s.t, [a, b])
                    parts.append(s.n[lo:hi])
            return np.concatenate(parts) if parts else np.zeros(0)
        raw.append((s, sizes(["idle"]), sizes([n for n in names if _loaded(n)])))
    at = p.alpha / max(len(raw), 1)
    out = []
    for s, a, b in raw:
        sec = s.proto != "udp"
        if len(a) < 50 or len(b) < 50:
            out.append(_result("cover_record_size", s.key, "INSUFFICIENT", "fewer than 50 records in a phase",
                               {}, {}, {"idle": len(a), "loaded": len(b)}, secondary=sec))
            continue
        vals, cnt = np.unique(np.concatenate([a, b]), return_counts=True)
        top = vals[np.argsort(-cnt)[:12]]
        def hist(x):
            h = [int((x == v).sum()) for v in top]
            return h + [int(len(x) - sum(h))]
        tab = np.array([hist(a), hist(b)])
        tab = tab[:, tab.sum(0) > 0]
        modal = float(max((a == top[0]).mean(), 0))
        if tab.shape[1] < 2:
            chi, pv, v = 0.0, 1.0, 0.0
        else:
            chi, pv, _, _ = stats.chi2_contingency(tab)
            v = math.sqrt(chi / tab.sum())
        stat = {"cramers_v": _r(v), "p": _r(float(pv)), "modal_size": _r(float(top[0])), "idle_modal_share": _r(modal),
                "distinct_sizes": int(len(vals))}
        thr = {"alpha_per_test": _r(at), "v_over": p.size_vmin}
        note = " (secondary: on TCP a record is a recv() chunk, not a packet)" if sec else ""
        if pv < at and v > p.size_vmin:
            out.append(_result("cover_record_size", s.key, "FAIL", "record sizes differ between idle and load "
                               f"(Cramer's V={v:.2f}){note}", stat, thr, {"idle": len(a), "loaded": len(b)},
                               secondary=sec))
        else:
            out.append(_result("cover_record_size", s.key, "PASS", f"record sizes look the same idle and loaded{note}",
                               stat, thr, {"idle": len(a), "loaded": len(b)}, secondary=sec))
    return out


# ── end to end ───────────────────────────────────────────────────────────────


def _endpoint_series(trace: Trace, p: Params, nodes: List[str], t0: float, nb: int, b: float
                     ) -> Tuple[np.ndarray, np.ndarray]:
    """Egress (sender side) and ingress (receiver side) bytes per bin per node."""
    idx = {n: i for i, n in enumerate(nodes)}
    E = np.zeros((len(nodes), nb))
    I = np.zeros((len(nodes), nb))
    sides = {s.side for s in trace.streams}
    rside = p.receiver_side if p.receiver_side in sides else p.sender_side
    for s in trace.streams:
        if not len(s.t):
            continue
        bi = ((s.t - t0) / b).astype(int)
        ok = (bi >= 0) & (bi < nb)
        h = np.bincount(bi[ok], weights=s.n[ok], minlength=nb)[:nb]
        if s.side == p.sender_side and s.sender in idx:
            E[idx[s.sender]] += h
        if s.side == rside and s.receiver in idx:
            I[idx[s.receiver]] += h
    return E, I


def _max_lag(msgs: List[Message], p: Params) -> float:
    if p.flow_max_lag_s is not None:
        return float(p.flow_max_lag_s)
    d = np.array([m.tr - m.ts for m in msgs])
    return float(np.clip(np.quantile(d, 0.95), p.flow_bin_s, 120.0))


def _endpoints(sends: Dict[str, Dict[str, Any]], msgs: List[Message]) -> List[str]:
    return sorted({str(s.get("src")) for s in sends.values()} | {m.dst for m in msgs})


def check_flow_match(trace: Trace, p: Params) -> List[Dict[str, Any]]:
    """Match each sender's egress series to its receiver's ingress series."""
    sends, msgs = messages(trace)
    if len(msgs) < p.min_messages:
        return [_result("flow_match", "*", "INSUFFICIENT" if msgs else "N/A",
                        f"{len(msgs)} delivered messages; flow matching needs {p.min_messages}", {}, {}, len(msgs))]
    nodes = _endpoints(sends, msgs)
    if len(nodes) < 3:
        return [_result("flow_match", "*", "N/A", "fewer than three endpoints: every receiver is the partner",
                        {}, {}, len(nodes))]
    idx = {n: i for i, n in enumerate(nodes)}
    lo, hi = trace.span()
    b = p.flow_bin_s
    nb = int((hi - lo) // b) + 1
    E, I = _endpoint_series(trace, p, nodes, lo, nb, b)
    L = max(0, int(math.ceil(_max_lag(msgs, p) / b)))
    N = len(nodes)
    # burst-coincidence matcher: per receiver, does a window [p, p+L] hold an exceedance?
    thrE = np.quantile(E, 0.95, axis=1)
    thrI = np.quantile(I, 0.95, axis=1)
    if nb > L:
        Z = np.lib.stride_tricks.sliding_window_view(I, L + 1, axis=1).max(axis=2) > thrI[:, None]
    else:
        Z = np.zeros((N, 0), dtype=bool)
    base = Z.mean(axis=1) if Z.shape[1] else np.zeros(N)
    sb = np.array([idx[m.src] for m in msgs if m.src in idx])
    rb = np.array([idx[m.dst] for m in msgs if m.src in idx])
    tb = np.array([int((m.ts - lo) / b) for m in msgs if m.src in idx])
    rows = []
    for k in p.flow_obs:
        S = (nb - L) // k
        if S < 1:
            continue
        seg = tb // k
        keep = seg < S
        pos: Dict[Tuple[int, int], set] = {}
        for s_, r_, g in zip(sb[keep], rb[keep], seg[keep]):
            if s_ != r_:
                pos.setdefault((int(s_), int(g)), set()).add(int(r_))
        res = {"ncc": ([], [], []), "burst": ([], [], [])}   # pos scores, neg scores, normalised ranks
        for (s_, g), recv in sorted(pos.items()):
            st = g * k
            x = E[s_, st:st + k]
            xs = x.std()
            ncc = np.zeros(N)
            if xs > 0:
                xz = (x - x.mean()) / xs
                best = np.full(N, -np.inf)
                for lag in range(L + 1):
                    Y = I[:, st + lag:st + lag + k]
                    ys = Y.std(axis=1)
                    c = np.where(ys > 0, ((Y - Y.mean(axis=1, keepdims=True)) @ xz) / (k * np.where(ys > 0, ys, 1)), 0)
                    best = np.maximum(best, c)
                ncc = best
            B = np.nonzero(x > thrE[s_])[0] + st
            burst = (Z[:, B].mean(axis=1) - base) if len(B) and Z.shape[1] else np.zeros(N)
            cand = np.array([j for j in range(N) if j != s_])
            for nm, sc in (("ncc", ncc), ("burst", burst)):
                cs = sc[cand]
                rk = stats.rankdata(-cs)  # 1 = best, ties averaged
                C = len(cand)
                for ci, j in enumerate(cand):
                    if j in recv:
                        res[nm][0].append(float(cs[ci]))
                        res[nm][2].append((rk[ci] - 1) / max(C - 1, 1))
                    else:
                        res[nm][1].append(float(cs[ci]))
        rows.append((k, res))
    m = sum(len(p.flow_fprs) + 1 for _ in rows for _ in ("ncc", "burst"))
    at = p.alpha / max(m, 1)
    zt = _z(at) + _z(1 - p.power)
    C = N - 1
    var_u = (C + 1) / (12 * (C - 1)) if C > 1 else 1 / 12
    out = []
    for k, res in rows:
        for nm, (ps, ns, us) in res.items():
            scope = f"{nm} obs={k}"
            npos, nneg = len(ps), len(ns)
            if npos < p.flow_min_pos:
                out.append(_result("flow_match", scope, "INSUFFICIENT",
                                   f"{npos} true sender-receiver flows at {k} observations; need {p.flow_min_pos}",
                                   {}, {}, {"pos": npos, "neg": nneg}))
                continue
            us_ = np.array(us)
            mu = float(us_.mean())
            zr = (0.5 - mu) / math.sqrt(var_u / npos)
            prk = float(stats.norm.sf(zr))
            top1 = float((us_ == 0).mean())
            stat: Dict[str, Any] = {"mean_norm_rank": _r(mu), "rank_p": _r(prk), "top1": _r(top1),
                                    "top1_chance": _r(1 / C), "candidates": C, "rates": {}}
            fails = []
            if prk < at and mu < 0.5 - p.flow_rank_effect:
                fails.append(f"the true receiver ranks at {mu:.2f} of the field (chance 0.5), first in {top1:.0%}")
            P, Nn = np.array(ps), np.array(ns)
            for fpr in p.flow_fprs:
                if nneg < 10 / fpr or npos < 30:
                    stat["rates"][str(fpr)] = {"tpr": None, "why": f"{nneg} negatives and {npos} positives are "
                                               f"too few for a rate at FPR {fpr}: read the rank instead"}
                    continue
                thr = float(np.quantile(Nn, 1 - fpr, method="higher"))
                tp = int((P > thr).sum())
                fa = float((Nn > thr).mean())
                tpr = tp / npos
                pv = float(stats.binom.sf(tp - 1, npos, max(fa, 1 / nneg)))
                ci = wilson(tp, npos)
                stat["rates"][str(fpr)] = {"tpr": _r(tpr), "ci95": [_r(ci[0]), _r(ci[1])], "fpr_actual": _r(fa),
                                           "p": _r(pv)}
                if pv < at and tpr >= fa + p.flow_rate_effect:
                    fails.append(f"TPR {tpr:.2f} at FPR {fa:.3f}")
            thrd = {"alpha_per_test": _r(at), "rank_below": 0.5 - p.flow_rank_effect,
                    "tpr_over_fpr_by": p.flow_rate_effect}
            det = {"detectable_mean_rank": _r(0.5 - zt * math.sqrt(var_u / npos))}
            n = {"pos": npos, "neg": nneg}
            if fails:
                out.append(_result("flow_match", scope, "FAIL", f"the {nm} matcher pairs senders with their receivers "
                                   f"after {k} observations: " + "; ".join(fails), stat, thrd, n, det))
            elif zt * math.sqrt(var_u / npos) > p.flow_rank_effect:
                out.append(_result("flow_match", scope, "INSUFFICIENT", f"no match seen, but {npos} true flows could "
                                   f"only reveal a mean rank below {0.5 - zt * math.sqrt(var_u / npos):.2f} "
                                   f"(a pass needs {0.5 - p.flow_rank_effect:.2f}): more messages", stat, thrd, n,
                                   det))
            else:
                out.append(_result("flow_match", scope, "PASS", f"the {nm} matcher does no better than chance after "
                                   f"{k} observations (true receiver at {mu:.2f} of {C} candidates; chance 0.5)",
                                   stat, thrd, n, det))
    return out or [_result("flow_match", "*", "INSUFFICIENT", "the run is shorter than one observation segment",
                           {}, {}, 0)]


def check_intersection(trace: Trace, p: Params) -> List[Dict[str, Any]]:
    """Statistical disclosure over rounds: does a sender's partner stand out?"""
    sends, msgs = messages(trace)
    if len(msgs) < p.min_messages:
        return [_result("intersection", "*", "INSUFFICIENT" if msgs else "N/A",
                        f"{len(msgs)} delivered messages; need {p.min_messages}", {}, {}, len(msgs))]
    nodes = _endpoints(sends, msgs)
    if len(nodes) < 3:
        return [_result("intersection", "*", "N/A", "fewer than three endpoints", {}, {}, len(nodes))]
    idx = {n: i for i, n in enumerate(nodes)}
    lo, hi = trace.span()
    _, I = _endpoint_series(trace, p, nodes, lo, int((hi - lo) // 1.0) + 1, 1.0)
    R = int(round(p.round_s))
    lag = int(math.ceil(_max_lag(msgs, p)))
    nr = (I.shape[1] - lag) // R
    if nr < 2 * p.intersect_min_rounds:
        return [_result("intersection", "*", "INSUFFICIENT", f"{nr} rounds of {R} s; need "
                        f"{2 * p.intersect_min_rounds}", {}, {}, nr)]
    cs = np.concatenate([np.zeros((len(nodes), 1)), np.cumsum(I, axis=1)], axis=1)
    st = np.arange(nr) * R
    A = cs[:, st + R + lag] - cs[:, st]               # ingress in the round and the delay after it
    sd = A.std(axis=1)
    Az = (A - A.mean(axis=1, keepdims=True)) / np.where(sd > 0, sd, 1)[:, None]
    by_sender: Dict[str, List[Tuple[int, str]]] = {}
    for sid, s in sends.items():
        src = str(s.get("src"))
        if src in idx:
            r = int((float(s["t"]) - lo) // R)
            if 0 <= r < nr:
                by_sender.setdefault(src, []).append((r, str(s.get("dst"))))
    partners: Dict[str, Dict[str, int]] = {}
    for m in msgs:
        partners.setdefault(m.src, {}).setdefault(m.dst, 0)
        partners[m.src][m.dst] += 1
    senders = sorted(s for s in by_sender if s in partners)
    at = p.alpha / max(len(senders), 1)
    zc = _z(at)
    out = []
    for s in senders:
        rounds = sorted({r for r, _ in by_sender[s]})
        part = max(partners[s].items(), key=lambda kv: kv[1])[0]
        if part not in idx:
            continue
        n1 = len(rounds)
        mask = np.zeros(nr, bool)
        mask[rounds] = True
        n0 = int((~mask).sum())
        cand = [j for j in range(len(nodes)) if nodes[j] != s]
        if n1 < p.intersect_min_rounds or n0 < p.intersect_min_rounds:
            out.append(_result("intersection", s, "INSUFFICIENT", f"{n1} rounds with a send by {s}; need "
                               f"{p.intersect_min_rounds}", {}, {}, n1))
            continue
        bg = Az[:, ~mask].mean(axis=1)
        cum = np.cumsum(Az[:, rounds], axis=1) / np.arange(1, n1 + 1)
        score = cum - bg[:, None]                      # nodes x k
        sub = score[cand]
        top = np.array(cand)[np.argmax(sub, axis=0)]
        pj = idx[part]
        ok = top == pj
        conv = None
        if ok[-1]:
            bad = np.nonzero(~ok)[0]
            conv = int(bad[-1] + 2) if len(bad) else 1
        # adjacent rounds share the lag tail, so the variance of a mean is taken as twice the iid value
        sez = math.sqrt(2 * (1 / n1 + 1 / n0))
        zp = float(score[pj, -1] / sez)
        det_z = (zc + _z(1 - p.power)) * sez
        det_bytes = det_z * float(sd[pj])
        stat = {"partner": part, "partner_z": _r(zp), "partner_top": bool(ok[-1]), "rounds_to_converge": conv,
                "send_rounds": n1, "other_rounds": n0, "top_candidate": nodes[int(top[-1])],
                "partner_share_of_sends": _r(partners[s][part] / sum(partners[s].values()))}
        thr = {"alpha_per_test": _r(at), "z_over": _r(zc), "round_s": R, "lag_s": lag}
        det = {"detectable_extra_bytes_per_round": _r(det_bytes, 0), "in_sd": _r(det_z)}
        if ok[-1] and zp > zc:
            out.append(_result("intersection", s, "FAIL", f"after {conv} of {n1} rounds the observer's top candidate "
                               f"for {s}'s correspondent is the true one ({part}, z={zp:.1f})", stat, thr, n1, det))
        else:
            out.append(_result("intersection", s, "PASS", f"over {n1} rounds {s}'s correspondent never stands out "
                               f"(z={zp:.1f}, needs {zc:.1f}; an extra {det_bytes:,.0f} B per round would have)",
                               stat, thr, n1, det))
    return out or [_result("intersection", "*", "INSUFFICIENT", "no sender with rounds", {}, {}, 0)]


def _delay_density(msgs: List[Message], trace: Trace) -> Tuple[float, Any]:
    tp = truth_params(trace)
    d = np.array([m.tr - m.ts for m in msgs])
    dmax = float(max(np.max(d), 1e-3))
    mu, hops = tp.get("mix_mean_s"), tp.get("hops")
    if mu and hops:
        g = stats.gamma(a=float(hops), scale=float(mu))
        return max(dmax, float(g.ppf(0.999))), (lambda x: g.pdf(x) + 1e-12)
    edges = np.linspace(0, dmax * 1.0001, 41)
    h, _ = np.histogram(d, bins=edges, density=True)
    h = h + 1e-6 * h.max()
    return dmax, (lambda x: h[np.clip(np.searchsorted(edges, x, side="right") - 1, 0, len(h) - 1)])


def _posteriors(trace: Trace) -> Tuple[List[str], List[Message], np.ndarray]:
    """Per delivered message, the observer's posterior over senders, given every
    send time and the delay distribution (empirical, or Gamma(hops, mix mean) when
    the truth declares `mix_mean_s` and `hops`)."""
    sends, msgs = messages(trace)
    senders = sorted({str(s.get("src")) for s in sends.values()})
    si = {s: i for i, s in enumerate(senders)}
    st = np.array([float(s["t"]) for s in sends.values()])
    ss = np.array([si[str(s.get("src"))] for s in sends.values()])
    o = np.argsort(st)
    st, ss = st[o], ss[o]
    dmax, f = _delay_density(msgs, trace)
    P = np.zeros((len(msgs), len(senders)))
    for i, m in enumerate(msgs):
        a, b = np.searchsorted(st, [m.tr - dmax, m.tr], side="right")
        w = f(m.tr - st[a:b])
        np.add.at(P[i], ss[a:b], w)
        tot = P[i].sum()
        if tot > 0:
            P[i] /= tot
        else:
            P[i, si[m.src]] = 1.0
    return senders, msgs, P


def _entropy(P: np.ndarray) -> np.ndarray:
    with np.errstate(divide="ignore", invalid="ignore"):
        return -np.nansum(np.where(P > 0, P * np.log2(P), 0), axis=-1)


def check_anonymity_message(trace: Trace, p: Params) -> List[Dict[str, Any]]:
    sends, msgs = messages(trace)
    if len(msgs) < p.min_messages:
        return [_result("anonymity_message", "*", "INSUFFICIENT" if msgs else "N/A",
                        f"{len(msgs)} delivered messages; need {p.min_messages}", {}, {}, len(msgs))]
    senders, msgs, P = _posteriors(trace)
    H = _entropy(P)
    si = {s: i for i, s in enumerate(senders)}
    pt = np.array([P[i, si[m.src]] for i, m in enumerate(msgs)])
    top = np.array([int(np.argmax(P[i]) == si[m.src]) for i, m in enumerate(msgs)])
    med = float(np.median(H))
    stat = {"entropy_bits": {"median": _r(med), "mean": _r(float(H.mean())), "p5": _r(float(np.quantile(H, 0.05)))},
            "max_bits": _r(math.log2(len(senders))), "senders": len(senders),
            "effective_set_median": _r(2 ** med), "true_sender_mean_posterior": _r(float(pt.mean())),
            "true_sender_top": _r(float(top.mean())),
            "observer": "knows every send time and the delay distribution (mixing alone, cover not counted)"}
    thr = {"median_entropy_at_least": p.min_entropy_bits}
    if med < p.min_entropy_bits:
        return [_result("anonymity_message", "*", "FAIL", f"a delivered message's sender is typically one of "
                        f"{2 ** med:.1f} nodes (median {med:.2f} bits of a possible {math.log2(len(senders)):.2f})",
                        stat, thr, len(msgs))]
    return [_result("anonymity_message", "*", "PASS", f"a delivered message hides among {2 ** med:.1f} likely senders "
                    f"at the median ({med:.2f} of {math.log2(len(senders)):.2f} bits) against an observer who sees "
                    "every send", stat, thr, len(msgs))]


def check_anonymity_client(trace: Trace, p: Params) -> List[Dict[str, Any]]:
    """Per receiver over the run: combine every message it received (product of
    posteriors) and see whether its main correspondent emerges. Assumes a
    receiver has one main correspondent; reports, it does not judge."""
    sends, msgs = messages(trace)
    if len(msgs) < p.min_messages:
        return [_result("anonymity_client", "*", "INSUFFICIENT" if msgs else "N/A",
                        f"{len(msgs)} delivered messages; need {p.min_messages}", {}, {}, len(msgs))]
    senders, msgs, P = _posteriors(trace)
    si = {s: i for i, s in enumerate(senders)}
    out = []
    by_r: Dict[str, List[int]] = {}
    for i, m in enumerate(msgs):
        by_r.setdefault(m.dst, []).append(i)
    exposed = 0
    for r, ix in sorted(by_r.items()):
        cnt: Dict[str, int] = {}
        for i in ix:
            cnt[msgs[i].src] = cnt.get(msgs[i].src, 0) + 1
        main, k = max(cnt.items(), key=lambda kv: kv[1])
        logp = np.log(P[ix] + 1e-3).sum(axis=0)
        if r in si:
            logp[si[r]] = -np.inf
        post = np.exp(logp - logp.max())
        post /= post.sum()
        h = float(_entropy(post[None, :])[0])
        rank = int((post > post[si[main]]).sum() + 1)
        exp_ = rank == 1 and post[si[main]] > 0.9
        exposed += int(exp_)
        stat = {"messages": len(ix), "main_correspondent": main, "main_share": _r(k / len(ix)), "rank": rank,
                "posterior": _r(float(post[si[main]])), "entropy_bits": _r(h),
                "max_bits": _r(math.log2(max(len(senders) - 1, 1)))}
        out.append(_result("anonymity_client", r, "INFO",
                           f"combining {len(ix)} messages at {r}, its main correspondent {main} ranks {rank} with "
                           f"posterior {float(post[si[main]]):.2f} ({h:.2f} bits left)"
                           + (": exposed" if exp_ else ""), stat, {"exposed_if_posterior_over": 0.9}, len(ix),
                           observer="knows every send time; mixing alone"))
    return out


def _layers(trace: Trace) -> Tuple[Dict[int, List[str]], Dict[str, Dict[int, str]]]:
    decl = [r for r in trace.truth if r.get("ev") == "layers"]
    paths: Dict[str, Dict[int, str]] = {}
    for r in trace.truth:
        if r.get("ev") == "hop":
            paths.setdefault(str(r["id"]), {})[int(r["layer"])] = str(r["relay"])
    layers: Dict[int, List[str]] = {}
    if decl:
        for i, rel in enumerate(decl[-1]["layers"], start=1):
            layers[i] = [str(x) for x in rel]
    else:
        for hp in paths.values():
            for l, rel in hp.items():
                layers.setdefault(l, [])
                if rel not in layers[l]:
                    layers[l].append(rel)
        layers = {l: sorted(v) for l, v in layers.items()}
    return dict(sorted(layers.items())), paths


def check_paths_uniform(trace: Trace, p: Params) -> List[Dict[str, Any]]:
    layers, paths = _layers(trace)
    if not paths:
        return [_result("paths_uniform", "*", "N/A", "no hop records: the nodes did not expose onion paths",
                        {}, {}, 0)]
    at = p.alpha / max(len(layers), 1)
    out = []
    for l, rel in layers.items():
        cnt = np.array([sum(1 for hp in paths.values() if hp.get(l) == r) for r in rel], dtype=float)
        n = int(cnt.sum())
        k = len(rel)
        if k < 2 or n < 5 * k:
            out.append(_result("paths_uniform", f"layer {l}", "INSUFFICIENT", f"{n} hops over {k} relays; need "
                               f"{5 * k}", {"counts": dict(zip(rel, cnt.astype(int).tolist()))}, {}, n))
            continue
        chi, pv = stats.chisquare(cnt)
        share = cnt / n
        dev = float(np.max(np.abs(share * k - 1)))
        # smallest Cohen's w detectable at the per-test alpha with the stated power
        crit = stats.chi2.isf(at, k - 1)
        lo_, hi_ = 0.0, 50.0
        for _ in range(60):
            mid = (lo_ + hi_) / 2
            if stats.ncx2.sf(crit, k - 1, mid) < p.power:
                lo_ = mid
            else:
                hi_ = mid
        w = math.sqrt(hi_ / n)
        stat = {"counts": dict(zip(rel, cnt.astype(int).tolist())), "chi2": _r(float(chi)), "p": _r(float(pv)),
                "max_rel_dev": _r(dev)}
        thr = {"alpha_per_test": _r(at), "rel_dev_over": p.path_share_effect}
        det = {"cohens_w": _r(w), "note": "a relay at twice its peers' share among 3 is w=0.35"}
        if pv < at and dev > p.path_share_effect:
            hot = rel[int(np.argmax(np.abs(share * k - 1)))]
            out.append(_result("paths_uniform", f"layer {l}", "FAIL", f"relay choice in layer {l} is not uniform: "
                               f"{hot} carries {share[rel.index(hot)]:.0%} against {1 / k:.0%}", stat, thr, n, det))
        else:
            out.append(_result("paths_uniform", f"layer {l}", "PASS", f"relays in layer {l} are chosen uniformly "
                               f"within what {n} hops can show (w={w:.2f})", stat, thr, n, det))
    return out


def check_paths_compromise(trace: Trace, p: Params) -> List[Dict[str, Any]]:
    """With a set of compromised relays, how often is a whole path adversarial,
    and how fast does a client's chance of one such message grow with volume?"""
    layers, paths = _layers(trace)
    if not paths:
        return [_result("paths_compromise", "*", "N/A", "no hop records", {}, {}, 0)]
    sends, _ = messages(trace)
    allrel = sorted({r for v in layers.values() for r in v})
    rng = np.random.default_rng(0)
    if isinstance(p.compromised, (list, tuple)):
        sets = [frozenset(str(x) for x in p.compromised)]
    else:
        f = 1 / 3 if p.compromised is None else float(p.compromised)
        size = max(1, int(round(f * len(allrel))))
        allc = list(combinations(allrel, size))
        if len(allc) > 300:
            allc = [tuple(rng.choice(allrel, size, replace=False)) for _ in range(300)]
        sets = [frozenset(c) for c in allc]
    full = {i: hp for i, hp in paths.items() if all(l in hp for l in layers)}
    n = len(full)
    if n < p.min_messages:
        return [_result("paths_compromise", "*", "INSUFFICIENT", f"{n} complete paths; need {p.min_messages}",
                        {}, {}, n)]
    ids = sorted(full, key=lambda i: float(sends.get(i, {}).get("t", 0)))
    by_client: Dict[str, List[int]] = {}
    for j, i in enumerate(ids):
        by_client.setdefault(str(sends.get(i, {}).get("src", "?")), []).append(j)
    vols = [v for v in (1, 3, 10, 30, 100, 300, 1000) if v <= max(len(x) for x in by_client.values())]
    at = p.alpha / len(sets)
    obs_tot = exp_tot = 0.0
    worst = (1.0, None, 0, 0.0)
    emp = np.zeros(len(vols))
    cf = np.zeros(len(vols))
    pcs = []
    for C in sets:
        pc = float(np.prod([len(C & set(layers[l])) / len(layers[l]) for l in layers]))
        pcs.append(pc)
        hit = np.array([all(full[i][l] in C for l in layers) for i in ids])
        k = int(hit.sum())
        obs_tot += k
        exp_tot += n * pc
        if pc < 1:
            pv = float(stats.binom.sf(k - 1, n, pc)) if k > 0 else 1.0
            if pv < worst[0]:
                worst = (pv, sorted(C), k, n * pc)
        for vi, v in enumerate(vols):
            got = [bool(hit[js[:v]].any()) for js in by_client.values() if len(js) >= v]
            emp[vi] += np.mean(got) if got else 0.0
            cf[vi] += 1 - (1 - pc) ** v
    emp /= len(sets)
    cf /= len(sets)
    pbar = float(np.mean(pcs))
    def vol_for(q):
        vals = [math.log(1 - q) / math.log(1 - x) for x in pcs if 0 < x < 1]
        return _r(float(np.median(vals)), 1) if vals else None
    stat = {"sets": len(sets), "set_size": len(next(iter(sets))), "full_paths": n,
            "fully_compromised": {"observed": _r(obs_tot / len(sets)), "expected": _r(exp_tot / len(sets))},
            "per_message_p_uniform": _r(pbar),
            "per_client_any_by_volume": [{"messages": v, "observed": _r(float(e)), "uniform_closed_form": _r(float(c))}
                                         for v, e, c in zip(vols, emp, cf)],
            "messages_for_50pct": vol_for(0.5), "messages_for_99pct": vol_for(0.99),
            "worst_set": {"relays": worst[1], "observed": worst[2], "expected": _r(worst[3]), "p": _r(worst[0])}}
    thr = {"alpha_per_test": _r(at), "ratio_over": p.compromise_ratio}
    ratio = worst[2] / worst[3] if worst[3] > 0 else 0
    if worst[0] < at and ratio > p.compromise_ratio:
        return [_result("paths_compromise", "*", "FAIL", f"compromised set {worst[1]} sees {worst[2]} whole paths "
                        f"against {worst[3]:.1f} expected under uniform choice", stat, thr, n)]
    return [_result("paths_compromise", "*", "INFO", f"with {stat['set_size']} of {len(allrel)} relays compromised a "
                    f"message's whole path is adversarial with probability {pbar:.3f}; a client is 50% likely to "
                    f"have one such message after {stat['messages_for_50pct']} messages (uniform choice, matched "
                    "by the sample)", stat, thr, n)]


def check_costs(trace: Trace, p: Params) -> List[Dict[str, Any]]:
    sends, msgs = messages(trace)
    out = []
    if not sends:
        return [_result(c, "*", "N/A", "no sends in the truth", {}, {}, 0)
                for c in ("costs_latency", "costs_overhead", "costs_delivery")]
    d = np.array([m.tr - m.ts for m in msgs])
    if len(d):
        q = np.quantile(d, [0.5, 0.95, 0.99])
        out.append(_result("costs_latency", "*", "INFO" if len(d) >= p.min_messages else "INSUFFICIENT",
                           f"end-to-end latency p50 {q[0]:.2f} s, p95 {q[1]:.2f} s, p99 {q[2]:.2f} s over "
                           f"{len(d)} deliveries", {"p50": _r(q[0]), "p95": _r(q[1]), "p99": _r(q[2]),
                                                    "mean": _r(float(d.mean()))}, {}, len(d)))
    else:
        out.append(_result("costs_latency", "*", "INSUFFICIENT", "no deliveries", {}, {}, 0))
    wire = sum(float(s.n.sum()) for s in _data_streams(trace, p.sender_side))
    payload = sum(float(s.get("n", 0) or 0) for s in sends.values())
    lo, hi = trace.span()
    out.append(_result("costs_overhead", "*", "INFO", f"the wire carried {wire / payload:,.1f} bytes per payload byte"
                       if payload else "no payload bytes declared",
                       {"wire_bytes": _r(wire, 0), "payload_bytes": _r(payload, 0),
                        "ratio": _r(wire / payload) if payload else None, "seconds": _r(hi - lo, 1)}, {},
                       len(sends)))
    got = {m.id for m in msgs}
    k, n = len(got), len(sends)
    ci = wilson(k, n)
    stat = {"delivered": k, "sent": n, "rate": _r(k / n), "ci95": [_r(ci[0]), _r(ci[1])],
            "wire_drops": trace.drops, "wire_lost": trace.lost}
    if n < p.min_messages:
        out.append(_result("costs_delivery", "*", "INSUFFICIENT", f"{n} sends", stat, {}, n))
    elif ci[1] < p.min_delivery:
        out.append(_result("costs_delivery", "*", "FAIL", f"{k} of {n} messages delivered ({k / n:.1%})", stat,
                           {"rate_at_least": p.min_delivery}, n))
    else:
        out.append(_result("costs_delivery", "*", "PASS", f"{k} of {n} messages delivered ({k / n:.1%})", stat,
                           {"rate_at_least": p.min_delivery}, n))
    return out


CHECK_FUNCS = [
    ("cover_volume", check_cover_volume), ("cover_timing", check_cover_timing), ("cover_rate", check_cover_rate),
    ("cover_load_predictor", check_cover_load_predictor), ("cover_record_size", check_cover_record_size),
    ("flow_match", check_flow_match), ("intersection", check_intersection),
    ("anonymity_message", check_anonymity_message), ("anonymity_client", check_anonymity_client),
    ("paths_uniform", check_paths_uniform), ("paths_compromise", check_paths_compromise),
    ("costs", check_costs),
]


def summarize(results: List[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    summ: Dict[str, Dict[str, Any]] = {}
    for r in results:
        s = summ.setdefault(r["check"], {"verdict": "N/A", "scopes": 0, "PASS": 0, "FAIL": 0, "INSUFFICIENT": 0,
                                         "INFO": 0, "N/A": 0, "secondary": bool(r.get("secondary")),
                                         "failing": [], "insufficient": [], "means": ""})
        s["scopes"] += 1
        s[r["verdict"]] += 1
        s["secondary"] = s["secondary"] and bool(r.get("secondary"))
        if r["verdict"] == "FAIL":
            s["failing"].append(r["scope"])
        if r["verdict"] == "INSUFFICIENT":
            s["insufficient"].append(r["scope"])
        if VERDICT_ORDER[r["verdict"]] > VERDICT_ORDER[s["verdict"]]:
            s["verdict"] = r["verdict"]
            s["means"] = r["means"]
        elif not s["means"]:
            s["means"] = r["means"]
    return summ


def report_trace(trace: Trace, params: Optional[Params] = None) -> Dict[str, Any]:
    p = params or Params()
    results: List[Dict[str, Any]] = []
    for name, fn in CHECK_FUNCS:
        if p.checks is not None:
            names = ("costs_latency", "costs_overhead", "costs_delivery") if name == "costs" else (name,)
            if not any(n in p.checks for n in names):
                continue
        got = fn(trace, p)
        if p.checks is not None:
            got = [r for r in got if r["check"] in p.checks]
        results.extend(got)
    summ = summarize(results)
    primary = [s for s in summ.values() if not s["secondary"]]
    if any(s["verdict"] == "FAIL" for s in primary):
        overall = "FAIL"
    elif any(s["verdict"] == "INSUFFICIENT" for s in primary):
        overall = "INSUFFICIENT"
    elif any(s["verdict"] == "PASS" for s in primary):
        overall = "PASS"
    else:
        overall = "N/A"
    _, msgs = messages(trace)
    lo, hi = trace.span()
    pd = asdict(p)
    return {"verdict": overall, "summary": summ, "checks": results, "params": pd,
            "inputs": {"streams": len(trace.streams), "records": int(sum(len(s.t) for s in trace.streams)),
                       "truth_records": len(trace.truth), "deliveries": len(msgs), "seconds": _r(hi - lo, 1),
                       "phases": [[n, _r(a, 3), _r(b, 3)] for n, a, b in phases(trace)]},
            "limits": ["a small mesh proves the mechanism, not anonymity at scale: entropies are capped at log2 of "
                       "the node count", "on TCP a wire record is a recv() chunk, not a packet: record sizes are "
                       "secondary", "the anonymity figures assume an observer who knows every send time, which "
                       "cover traffic denies: they measure mixing alone"]}


def report(work: Path, params: Optional[Params] = None) -> Dict[str, Any]:
    """Every check over `<work>`'s wire log and truth; one JSON document."""
    rep = report_trace(load(Path(work)), params)
    rep["work"] = str(work)
    return rep


# ── export for learned attackers ─────────────────────────────────────────────


def export(work: Path, out: Path, bin_s: float = 0.1) -> Dict[str, Any]:
    """Write per-stream windowed series and labels for an offline model.

    Layout of the .npz (all times in seconds from `t0`):
      t0 (scalar), bin_s (scalar)
      stream_key, stream_link, stream_dir, stream_side, stream_sender, stream_receiver, stream_proto: (S,) str
      bytes: (S, B) float32 bytes per bin; records: (S, B) int32 records per bin
      ev_stream (E,) int32, ev_t (E,) float64, ev_n (E,) float32: every data record, by stream index
      phase_names: (P,) str; phase: (B,) int16, index into phase_names, -1 outside any phase
      nodes: (N,) str; egress, ingress: (N, B) float32 (sender-side / receiver-side sums per node)
      msg_id, msg_src, msg_dst: (M,) str; msg_send_t, msg_recv_t, msg_n: (M,) float64
      hop_id: (H,) str; hop_layer: (H,) int16; hop_relay: (H,) str
    A flow-correlation model pairs rows of `egress` with rows of `ingress`
    (or event sequences from ev_*) and is scored against msg_src/msg_dst."""
    tr = load(Path(work))
    p = Params()
    lo, hi = tr.span()
    nb = int((hi - lo) // bin_s) + 1
    S = len(tr.streams)
    by = np.zeros((S, nb), np.float32)
    rc = np.zeros((S, nb), np.int32)
    ev_s, ev_t, ev_n = [], [], []
    for i, s in enumerate(tr.streams):
        bi = np.clip(((s.t - lo) / bin_s).astype(int), 0, nb - 1)
        by[i] = np.bincount(bi, weights=s.n, minlength=nb)[:nb]
        rc[i] = np.bincount(bi, minlength=nb)[:nb]
        ev_s.append(np.full(len(s.t), i, np.int32))
        ev_t.append(s.t - lo)
        ev_n.append(s.n.astype(np.float32))
    ph = phases(tr)
    pn = _phase_names(ph)
    pha = np.full(nb, -1, np.int16)
    for name, a, b in ph:
        i0, i1 = int((a - lo) // bin_s), int((b - lo) // bin_s)
        pha[max(i0, 0):min(i1, nb)] = pn.index(name)
    sends, msgs = messages(tr)
    nodes = sorted({s.sender for s in tr.streams} | {s.receiver for s in tr.streams})
    E, I = _endpoint_series(tr, p, nodes, lo, nb, bin_s)
    hops = [r for r in tr.truth if r.get("ev") == "hop"]
    arr = {
        "t0": np.float64(lo), "bin_s": np.float64(bin_s),
        "stream_key": np.array([s.key for s in tr.streams], dtype=str),
        "stream_link": np.array([s.link for s in tr.streams], dtype=str),
        "stream_dir": np.array([s.dir for s in tr.streams], dtype=str),
        "stream_side": np.array([s.side for s in tr.streams], dtype=str),
        "stream_sender": np.array([s.sender for s in tr.streams], dtype=str),
        "stream_receiver": np.array([s.receiver for s in tr.streams], dtype=str),
        "stream_proto": np.array([s.proto for s in tr.streams], dtype=str),
        "bytes": by, "records": rc,
        "ev_stream": np.concatenate(ev_s) if ev_s else np.zeros(0, np.int32),
        "ev_t": np.concatenate(ev_t) if ev_t else np.zeros(0),
        "ev_n": np.concatenate(ev_n) if ev_n else np.zeros(0, np.float32),
        "phase_names": np.array(pn, dtype=str), "phase": pha,
        "nodes": np.array(nodes, dtype=str), "egress": E.astype(np.float32), "ingress": I.astype(np.float32),
        "msg_id": np.array([m.id for m in msgs], dtype=str), "msg_src": np.array([m.src for m in msgs], dtype=str),
        "msg_dst": np.array([m.dst for m in msgs], dtype=str),
        "msg_send_t": np.array([m.ts - lo for m in msgs]), "msg_recv_t": np.array([m.tr - lo for m in msgs]),
        "msg_n": np.array([m.n for m in msgs]),
        "hop_id": np.array([str(h["id"]) for h in hops], dtype=str),
        "hop_layer": np.array([int(h["layer"]) for h in hops], dtype=np.int16),
        "hop_relay": np.array([str(h["relay"]) for h in hops], dtype=str),
    }
    out = Path(out)
    np.savez_compressed(out, **arr)
    return {"out": str(out), "streams": S, "bins": nb, "messages": len(msgs)}


# ── CLI ──────────────────────────────────────────────────────────────────────


def table(rep: Dict[str, Any]) -> str:
    lines = [f"GPA verdict: {rep['verdict']}   ({rep['inputs']['streams']} streams, "
             f"{rep['inputs']['records']:,} records, {rep['inputs']['deliveries']} deliveries, "
             f"{rep['inputs']['seconds']} s)",
             f"{'check':<22} {'verdict':<13} {'pass':>5} {'fail':>5} {'insuf':>5}  means"]
    for name in CHECKS:
        s = rep["summary"].get(name)
        if not s:
            continue
        v = s["verdict"] + ("*" if s["secondary"] and s["verdict"] == "FAIL" else "")
        lines.append(f"{name:<22} {v:<13} {s['PASS']:>5} {s['FAIL']:>5} {s['INSUFFICIENT']:>5}  {s['means'][:150]}")
    if any(s["secondary"] for s in rep["summary"].values()):
        lines.append("* secondary: does not decide the overall verdict")
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "export":
        ap = argparse.ArgumentParser(prog="python3 -m harness.native.gpa export")
        ap.add_argument("work", type=Path)
        ap.add_argument("out", type=Path)
        ap.add_argument("--bin", type=float, default=0.1)
        a = ap.parse_args(argv[1:])
        print(json.dumps(export(a.work, a.out, a.bin)))
        return 0
    ap = argparse.ArgumentParser(prog="python3 -m harness.native.gpa", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("work", type=Path)
    ap.add_argument("--json", action="store_true", help="print the whole report as JSON")
    ap.add_argument("--param", action="append", default=[], metavar="K=V", help="override a Params field")
    a = ap.parse_args(argv)
    kv = dict(x.split("=", 1) for x in a.param)
    rep = report(a.work, Params.from_overrides(kv))
    print(json.dumps(rep, indent=1, default=str) if a.json else table(rep))
    return {"PASS": 0, "N/A": 0, "INSUFFICIENT": 3, "FAIL": 1}.get(rep["verdict"], 2)


if __name__ == "__main__":
    sys.exit(main())
