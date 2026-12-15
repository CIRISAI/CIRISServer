"""Known-answer tests for harness/native/gpa.py on synthetic traces.

    python3 -m unittest harness.native.tests.test_gpa -v

Each injected leak must be caught by the check meant to catch it; clean traces
must pass every check, and across many seeds each check's false-alarm count is
held low. The measured numbers are printed (GPA.md records a longer sweep).
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

import numpy as np

from harness.native import gpa
from harness.native import gpa_synth as gs
from harness.native.truth import Truth

ROOT = Path(__file__).resolve().parents[3]


def summary(rep, check):
    return rep["summary"][check]


def scopes(rep, check, verdict=None):
    return [r for r in rep["checks"] if r["check"] == check and (verdict is None or r["verdict"] == verdict)]


class Clean(unittest.TestCase):
    """Perfect cover and exponential mixing: nothing to see."""

    @classmethod
    def setUpClass(cls):
        cls.link = gs.run("link", None, 11)
        cls.mesh = gs.run("mesh", None, 11)

    def test_every_cover_check_passes(self):
        for c in gs.LINK_CHECKS:
            s = summary(self.link, c)
            self.assertEqual(s["verdict"], "PASS", f"{c}: {s}")
        self.assertEqual(self.link["verdict"], "PASS")

    def test_load_predictor_is_at_chance(self):
        for r in scopes(self.link, "cover_load_predictor"):
            for nm in ("logistic", "threshold"):
                lo, hi = r["statistic"][nm]["ci95"]
                self.assertLess(lo, 0.5 + 0.05, (r["scope"], nm, r["statistic"][nm]))
            self.assertLessEqual(r["detectable"]["detectable_bacc"], 0.6)

    def test_flow_matcher_is_at_chance(self):
        s = summary(self.mesh, "flow_match")
        self.assertEqual(s["FAIL"], 0, s)
        passed = scopes(self.mesh, "flow_match", "PASS")
        self.assertGreaterEqual(len(passed), 4)
        for r in passed:
            self.assertGreater(r["statistic"]["mean_norm_rank"], 0.38, r)

    def test_intersection_never_converges(self):
        for r in scopes(self.mesh, "intersection"):
            self.assertEqual(r["verdict"], "PASS", r)
            self.assertLess(r["statistic"]["partner_z"], r["threshold"]["z_over"])

    def test_mesh_checks(self):
        self.assertEqual(summary(self.mesh, "anonymity_message")["verdict"], "PASS")
        self.assertEqual(summary(self.mesh, "paths_uniform")["verdict"], "PASS")
        self.assertEqual(summary(self.mesh, "paths_compromise")["verdict"], "INFO")
        self.assertEqual(summary(self.mesh, "costs_delivery")["verdict"], "PASS")
        st = scopes(self.mesh, "paths_compromise")[0]["statistic"]
        # 3 of 9 relays, one per layer at best: (1/3)^3 per message for such sets, averaged over all sets
        for row in st["per_client_any_by_volume"]:
            self.assertAlmostEqual(row["observed"], row["uniform_closed_form"], delta=0.08)


class Leaks(unittest.TestCase):
    """One leak at a time; the named check must FAIL. Margins are printed."""

    def caught(self, leak, seed=21):
        kind, check = gs.CATCHES[leak]
        rep = gs.run(kind, leak, seed)
        s = summary(rep, check)
        self.assertEqual(s["verdict"], "FAIL", f"{leak} not caught by {check}: {s}")
        return rep, scopes(rep, check, "FAIL")

    def test_rate_rises_under_load(self):
        rep, fails = self.caught("rate_under_load")
        rel = max(r["statistic"]["rel_diff"] for r in fails)
        print(f"\n  rate_under_load: cover_volume rel diff {rel:.3f} vs threshold 0.05; "
              f"{len(fails)} of {len(scopes(rep, 'cover_volume'))} scopes")
        self.assertGreater(rel, 0.2)

    def test_cover_stops_when_idle(self):
        rep, fails = self.caught("idle_gap")
        self.assertTrue(all(r["statistic"]["rel_diff"] == 1.0 for r in fails))
        self.assertEqual(summary(rep, "cover_load_predictor")["verdict"], "FAIL")
        self.assertEqual(summary(rep, "cover_rate")["verdict"], "FAIL")

    def test_regular_gaps_under_saturation(self):
        rep, fails = self.caught("regular_saturated")
        d = [r["statistic"]["phases"]["saturated"]["ks_fit_D"] for r in fails]
        print(f"\n  regular_saturated: cover_timing KS D {min(d):.3f}..{max(d):.3f} vs threshold 0.05")
        # every direction is caught; the reverse direction's proofs stay Poisson, so the CV only falls
        self.assertEqual(len(fails), len(scopes(rep, "cover_timing")))
        self.assertGreater(min(d), 0.2)
        for r in fails:
            self.assertLess(r["statistic"]["phases"]["saturated"]["cv"], r["statistic"]["phases"]["idle"]["cv"])

    def test_burst_passes_straight_through(self):
        rep, fails = self.caught("burst")
        best = min(r["statistic"]["mean_norm_rank"] for r in fails)
        print(f"\n  burst: flow_match mean normalised rank {best:.3f} (chance 0.5, fail below 0.4); "
              f"{len(fails)} of {len(scopes(rep, 'flow_match'))} scopes")
        self.assertEqual(summary(rep, "anonymity_message")["verdict"], "FAIL")

    def test_cover_only_on_some_links(self):
        rep, fails = self.caught("partial_cover")
        failing = {r["scope"] for r in fails}
        # c1 is uncovered: its uplink and downlink, both directions
        self.assertTrue(all("c1" in s for s in failing), failing)
        self.assertEqual(len(failing), 4)
        acc = min(max(r["statistic"]["logistic"]["balanced_accuracy"], r["statistic"]["threshold"]["balanced_accuracy"])
                  for r in fails)
        print(f"\n  partial_cover: cover_load_predictor balanced accuracy >= {acc:.2f} (fail at 0.55); "
              "covered links pass")
        for r in scopes(rep, "cover_load_predictor"):
            if "c1" not in r["scope"]:
                self.assertEqual(r["verdict"], "PASS", r)
        self.assertEqual(summary(rep, "cover_volume")["verdict"], "FAIL")

    def test_relay_chosen_twice_as_often(self):
        rep, fails = self.caught("biased_relay")
        self.assertEqual([r["scope"] for r in fails], ["layer 2"])
        st = fails[0]["statistic"]
        print(f"\n  biased_relay: paths_uniform chi2 {st['chi2']:.1f}, p {st['p']:.2g}, relative deviation "
              f"{st['max_rel_dev']:.2f} vs threshold 0.25")

    def test_intersection_with_partial_cover(self):
        rep, fails = self.caught("intersection")
        r = [x for x in fails if x["scope"] == "c0"]
        self.assertTrue(r, fails)
        st = r[0]["statistic"]
        print(f"\n  intersection: c0's partner z {st['partner_z']:.1f} vs {r[0]['threshold']['z_over']:.1f}, "
              f"top after {st['rounds_to_converge']} of {st['send_rounds']} rounds")
        self.assertEqual(st["partner"], "c1")
        # per message the sender still looks hidden; per client, the relationship emerges
        self.assertEqual(summary(rep, "anonymity_message")["verdict"], "PASS")

    def test_record_sizes_on_udp(self):
        rep, fails = self.caught("size")
        self.assertFalse(any(r.get("secondary") for r in fails))
        v = min(r["statistic"]["cramers_v"] for r in fails)
        print(f"\n  size: cover_record_size Cramer's V >= {v:.2f} vs threshold 0.10 (UDP: primary)")


class FalseAlarms(unittest.TestCase):
    """Clean traces across seeds: count each check's FAILs."""

    def sweep(self, kind, seeds):
        fails = {}
        for s in seeds:
            rep = gs.run(kind, None, s)
            for c, v in rep["summary"].items():
                fails[c] = fails.get(c, 0) + (v["verdict"] == "FAIL")
        return fails

    def test_clean_link_traces(self):
        n = 15
        fails = self.sweep("link", range(500, 500 + n))
        print(f"\n  false alarms over {n} clean link traces: {fails}")
        for c, k in fails.items():
            self.assertLessEqual(k, 1, f"{c}: {k} of {n}")

    def test_clean_mesh_traces(self):
        n = 8
        fails = self.sweep("mesh", range(600, 600 + n))
        print(f"\n  false alarms over {n} clean mesh traces: {fails}")
        for c, k in fails.items():
            self.assertLessEqual(k, 1, f"{c}: {k} of {n}")


class Insufficient(unittest.TestCase):
    def test_short_phases_are_insufficient_not_pass(self):
        tr = gs.synth(None, 3, n_clients=2, rpl=1, phases=(("idle", 40.0), ("busy", 40.0), ("saturated", 40.0)))
        rep = gpa.report_trace(tr, gpa.Params(checks=gs.LINK_CHECKS))
        for c in ("cover_volume", "cover_load_predictor"):
            self.assertEqual(summary(rep, c)["verdict"], "INSUFFICIENT", summary(rep, c))
            self.assertEqual(summary(rep, c)["PASS"], 0)
        self.assertEqual(rep["verdict"], "INSUFFICIENT")

    def test_few_messages(self):
        tr = gs.synth(None, 3, n_clients=3, rpl=3, relay_links=False, msg_rate=0.002,
                      phases=(("idle", 60.0), ("busy", 300.0)))
        rep = gpa.report_trace(tr, gpa.Params(checks=gs.MESH_CHECKS))
        for c in ("flow_match", "intersection", "anonymity_message"):
            self.assertIn(summary(rep, c)["verdict"], ("INSUFFICIENT", "N/A"), summary(rep, c))

    def test_nothing_to_judge(self):
        tr = gpa.Trace([], [])
        rep = gpa.report_trace(tr)
        self.assertNotIn("PASS", {s["verdict"] for s in rep["summary"].values()})
        self.assertEqual(summary(rep, "paths_uniform")["verdict"], "N/A")


class Files(unittest.TestCase):
    """The on-disk contract: wire.jsonl + truth.jsonl in, report/CLI/export out."""

    def setUp(self):
        self.d = Path(tempfile.mkdtemp(prefix="gpa-test-"))

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def test_round_trip_matches_in_memory(self):
        tr = gs.synth("idle_gap", 5, n_clients=2, rpl=1, msg_rate=0.2,
                      phases=(("idle", 200.0), ("busy", 200.0)))
        gs.write(tr, self.d)
        a = gpa.report_trace(tr, gpa.Params(checks=gs.LINK_CHECKS))
        b = gpa.report(self.d, gpa.Params(checks=gs.LINK_CHECKS))
        self.assertEqual({k: v["verdict"] for k, v in a["summary"].items()},
                         {k: v["verdict"] for k, v in b["summary"].items()})
        self.assertEqual(b["summary"]["cover_volume"]["verdict"], "FAIL")
        env = dict(os.environ, PYTHONPATH=str(ROOT))
        got = subprocess.run([sys.executable, "-m", "harness.native.gpa", str(self.d)], cwd=ROOT, env=env,
                             capture_output=True, text=True, timeout=120)
        self.assertEqual(got.returncode, 1, got.stderr)
        self.assertIn("cover_volume", got.stdout)
        got = subprocess.run([sys.executable, "-m", "harness.native.gpa", str(self.d), "--json",
                              "--param", "checks=[\"costs_delivery\"]"], cwd=ROOT, env=env,
                             capture_output=True, text=True, timeout=120)
        self.assertEqual(json.loads(got.stdout)["summary"]["costs_delivery"]["verdict"], "PASS")

    def test_export_layout(self):
        tr = gs.synth(None, 5, n_clients=3, rpl=3, relay_links=False, msg_rate=0.1,
                      phases=(("idle", 60.0), ("busy", 120.0)))
        gs.write(tr, self.d)
        out = self.d / "x.npz"
        info = gpa.export(self.d, out, bin_s=0.5)
        z = np.load(out)
        S, B = z["bytes"].shape
        self.assertEqual(S, info["streams"])
        self.assertEqual(z["phase"].shape, (B,))
        self.assertEqual(z["egress"].shape, (len(z["nodes"]), B))
        self.assertEqual(len(z["msg_src"]), info["messages"])
        self.assertEqual(int(z["records"].sum()), len(z["ev_t"]))
        self.assertAlmostEqual(float(z["bytes"].sum()), float(z["ev_n"].sum()), delta=1.0)
        self.assertEqual(set(z["hop_layer"].tolist()), {1, 2, 3})

    def test_truth_writer(self):
        t = Truth(self.d)
        t.shape("a>b", "home")
        t.phase("idle", t=100.0)
        t.send("m1", "a", "b", 10, t=101.0)
        t.recv("m1", "a", "b", 10, t=103.5)
        t.hop("m1", 1, "r1", t=102.0)
        t.param("mix_mean_s", 2.0)
        t.phase("end", t=110.0)
        recs = t.read()
        self.assertEqual([r["ev"] for r in recs], ["shape", "phase", "send", "recv", "hop", "param", "phase"])
        tr = gpa.load(self.d)
        sends, msgs = gpa.messages(tr)
        self.assertEqual((msgs[0].src, msgs[0].dst, msgs[0].tr - msgs[0].ts), ("a", "b", 2.5))
        self.assertEqual(gpa.shapes(tr)["a>b"]["rate"], 2800.0)
        self.assertEqual(gpa.phases(tr), [("idle", 100.0, 110.0)])

    def test_stage_emits_one_step_per_check(self):
        from harness.native import scenarios as sc
        tr = gs.synth("idle_gap", 5, n_clients=2, rpl=1, msg_rate=0.2, phases=(("idle", 200.0), ("busy", 200.0)))
        gs.write(tr, self.d)
        steps = sc.Steps("test")
        ctx = sc.Ctx(SimpleNamespace(work=self.d), SimpleNamespace(), steps)
        ctx.values["gpa_params"] = {"checks": list(gs.LINK_CHECKS)}
        sc.STAGES["gpa_report"](ctx)
        names = [r["step"] for r in steps.log]
        self.assertIn("gpa:cover_volume_NOT", names)
        self.assertIn("gpa:cover_volume_NOT", [r["step"] for r in steps.failures])
        self.assertIn("gpa:report", names)
        self.assertTrue((self.d / "gpa.json").exists())
        self.assertEqual(ctx.values["gpa_verdict"], "FAIL")


if __name__ == "__main__":
    unittest.main()
