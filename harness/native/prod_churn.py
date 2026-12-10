"""Throwaway nodes against a LIVE seat, and what the seat still holds for them.

`python3 -m harness.native.prod_churn --binary <release ciris-server> --work W
--peers 100 --seat-sample-cmd '<command that prints the seat sample>'`

The production counterpart of the scenario `seat_peer_memory` (CIRISEdge#1117).
The owner's ruling (2026-12-10): test load runs against the production
canonical on purpose, to harden it before scale.

Each throwaway node is a RELEASE build started with no `--bootstrap`, so it
dials the release's own canonicals. It is claimed by a fresh person, announces,
waits until its first sync has finished (its admitted rows stop rising), and is then KILLED (no clean
stop, as a CI runner ends). Its home is deleted. Its identity rows carry an
expiry (`CIRIS_NODE_IDENTITY_TTL_S`, `--ttl`).

The seat's memory report is loopback-only, so the seat is sampled by a command
this script is GIVEN and only runs: it must print one JSON object with
`memory` (the body of `GET /v1/node/diagnostics/memory`) and `metrics` (the
body of `GET /v1/federation/metrics`). It is run before the first node, every
`--sample-every` nodes, after the last, and after `--settle` seconds.

Ports 4800–4899, apart from the scenarios' 4600–4799, so both can run at once.
"""
from __future__ import annotations

import argparse
import json
import os
import shlex
import shutil
import signal
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, List, Optional

from .mesh import MeshError, Node, port_pair_free, wait_for

PORTS = range(4800, 4900, 2)


def seat_sample(cmd: str) -> Dict[str, Any]:
    """Run the given seat command; return the heap in use and the session counts."""
    got = subprocess.run(shlex.split(cmd), capture_output=True, text=True, timeout=90, check=False)
    if got.returncode != 0:
        raise MeshError(f"the seat sample command exited {got.returncode}: {got.stderr.strip()[-300:]}")
    try:
        body = json.loads(got.stdout)
    except ValueError as e:
        raise MeshError(f"the seat sample command did not print JSON: {e}; got {got.stdout[:200]!r}") from e
    mem = body.get("memory") or {}
    mem = mem.get("data") or mem
    met = body.get("metrics") or {}
    totals = (met.get("data") or met).get("metrics_totals") or {}
    return {"at": time.strftime("%H:%M:%SZ", time.gmtime()),
            "heap_in_use": int((mem.get("mallinfo2") or {}).get("uordblks") or 0),
            "rss_anon_kb": int(str((mem.get("proc") or {}).get("RssAnon") or "0").split()[0]),
            "sessions_started": int(totals.get("mesh_node_repl_started") or 0),
            "sessions_ended": int(totals.get("mesh_node_repl_ended") or 0),
            "first_sync_ids": int(totals.get("mesh_advertise_ids_first_sync") or 0)}


def mb(v: int) -> float:
    return round(v / 2**20, 1)


def say(step: str, **kw: Any) -> None:
    print(json.dumps({"at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "step": step, **kw}), flush=True)


def one(n: Node, ready_wait: float, sync_wait: float, quiet: float) -> Optional[str]:
    """Start, claim, announce, pull rows from the mesh, die."""
    try:
        n.start(health_timeout=ready_wait)
        n.claim()
        st, _ = n.api("POST", "/v1/federation/announce", {})
        if st not in (200, 201):
            return f"{n.name}: announce {st}"

        # A FULL first sync, not its first rows: the node's admitted-row count
        # has stopped rising for `quiet` seconds. (A node killed on its first
        # rows cost the seat about 1.9 MB served where a whole sync is about
        # 24 MB, and a seat's kept state for a peer is built over the whole
        # sync.)
        last = {"rows": -1, "at": time.monotonic()}

        def synced() -> Optional[bool]:
            st, body = n.api("GET", "/v1/federation/metrics", token=None, timeout=10)
            t = ((body or {}).get("data") or {}).get("metrics_totals") or {} if st == 200 else {}
            rows = int(t.get("mesh_row_admitted") or 0)
            if rows != last["rows"]:
                last["rows"], last["at"] = rows, time.monotonic()
                return None
            started = int(t.get("mesh_node_repl_started") or 0) >= 1
            return True if started and rows > 0 and time.monotonic() - last["at"] >= quiet else None
        wait_for(f"{n.name} to finish its first sync", synced, sync_wait, every=2.0)
        return None
    except MeshError as e:
        return f"{n.name}: {str(e)[:200]}"
    finally:
        if n.proc and n.proc.poll() is None:
            try:
                os.killpg(n.proc.pid, signal.SIGKILL)
                n.proc.wait(timeout=10)
            except (ProcessLookupError, subprocess.TimeoutExpired):
                pass
        n.proc = None


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="python3 -m harness.native.prod_churn", description=__doc__.split("\n\n")[0])
    ap.add_argument("--binary", type=Path, required=True, help="a RELEASE ciris-server (it dials the release's own canonicals)")
    ap.add_argument("--work", type=Path, required=True)
    ap.add_argument("--peers", type=int, default=100)
    ap.add_argument("--wave", type=int, default=6, help="throwaway nodes alive at once")
    ap.add_argument("--ttl", type=int, default=3600, help="CIRIS_NODE_IDENTITY_TTL_S for every throwaway node")
    ap.add_argument("--seat-sample-cmd", required=True, help="prints {\"memory\": …, \"metrics\": …} read on the seat")
    ap.add_argument("--sample-every", type=int, default=25)
    ap.add_argument("--settle", type=int, default=300, help="seconds after the last node is gone before the last sample")
    ap.add_argument("--peer-heap-kb", type=float, default=64.0, help="budget: heap the seat still holds per departed peer (KiB)")
    ap.add_argument("--ready-wait", type=float, default=240.0)
    ap.add_argument("--sync-wait", type=float, default=600.0)
    ap.add_argument("--quiet", type=float, default=15.0,
                    help="a node's first sync is over when its admitted rows have not risen for this many seconds")
    a = ap.parse_args(argv)
    binary = a.binary.resolve()
    if not binary.is_file():
        print(f"no binary at {binary}", file=sys.stderr)
        return 2
    work = a.work.resolve()
    work.mkdir(parents=True, exist_ok=True)
    samples: List[Dict[str, Any]] = []

    def sample(label: str, done: int) -> Dict[str, Any]:
        s = {"label": label, "peers_done": done, **seat_sample(a.seat_sample_cmd)}
        samples.append(s)
        say("seat", label=label, peers_done=done, heap_mb=mb(s["heap_in_use"]), rss_anon_mb=round(s["rss_anon_kb"] / 1024),
            sessions_started=s["sessions_started"], sessions_ended=s["sessions_ended"])
        return s

    before = sample("before", 0)
    done = failed = 0
    errors: List[str] = []
    t0 = time.monotonic()
    next_sample = a.sample_every
    for start in range(0, a.peers, a.wave):
        batch: List[Node] = []
        free = [p for p in PORTS if port_pair_free(p)]
        for i, p in zip(range(start, min(a.peers, start + a.wave)), free):
            name = f"prod{i:04d}"
            batch.append(Node(name=name, binary=binary, home=work / name / "home", port=p,
                              log_path=work / name / "node.log", dial=[],
                              env={"RUST_LOG": "info", "CIRIS_NODE_IDENTITY_TTL_S": str(a.ttl)},
                              production_mesh=True))
        if not batch:
            raise MeshError("no free port pair in 4800–4899")
        with ThreadPoolExecutor(max_workers=len(batch)) as pool:
            for err in pool.map(lambda n: one(n, a.ready_wait, a.sync_wait, a.quiet), batch):
                if err:
                    failed += 1
                    errors.append(err)
                else:
                    done += 1
        for n in batch:
            # A failed node's log is kept for the reader; a clean one leaves nothing.
            if any(e.startswith(n.name + ":") for e in errors):
                shutil.rmtree(n.home, ignore_errors=True)
            else:
                shutil.rmtree(n.home.parent, ignore_errors=True)
        time.sleep(1)
        if done + failed >= next_sample and start + a.wave < a.peers:
            next_sample += a.sample_every
            sample("during", done)
    after = sample("after_last", done)
    say("churn", done=done, failed=failed, secs=round(time.monotonic() - t0), errors=errors[:5])
    time.sleep(max(0, a.settle))
    settled = sample("settled", done)
    sessions = settled["sessions_started"] - before["sessions_started"]
    kept = settled["heap_in_use"] - before["heap_in_use"]
    per_peer = round(kept / max(1, done) / 1024, 1)
    per_session = round(kept / max(1, sessions) / 1024, 1)
    ok = done > 0 and per_peer <= a.peer_heap_kb
    # A seat whose heap FELL across the run was not at rest when it began (its
    # own store changes move tens of MB by themselves): that says nothing
    # about what it keeps per peer, in either direction.
    word = "INCONCLUSIVE" if kept < 0 else ("PASS" if ok else "FAIL")
    peak = max(samples, key=lambda s: s["rss_anon_kb"])
    verdict = {"verdict": word, "peers": done, "failed": failed,
               "rss_anon_mb": {"before": round(before["rss_anon_kb"] / 1024), "peak": round(peak["rss_anon_kb"] / 1024),
                               "peak_at": peak["label"], "settled": round(settled["rss_anon_kb"] / 1024)},
               "seat_sessions_started_in_window": sessions,
               "heap_mb": {"before": mb(before["heap_in_use"]), "after_last": mb(after["heap_in_use"]),
                           "settled": mb(settled["heap_in_use"])},
               "kept_kb_per_peer": per_peer, "kept_kb_per_seat_session": per_session,
               "budget_kb_per_peer": a.peer_heap_kb, "settle_s": a.settle,
               "note": "the seat is live: other peers' sessions in the window are in its numbers too "
                       "(kept_kb_per_seat_session divides by every session the seat started)"}
    say("verdict", **verdict)
    (work / "prod_churn.json").write_text(json.dumps({"samples": samples, **verdict, "errors": errors}, indent=1),
                                          encoding="utf-8")
    return {"PASS": 0, "FAIL": 1}.get(word, 3)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except MeshError as e:
        print(f"prod_churn: {e}", file=sys.stderr)
        sys.exit(2)
