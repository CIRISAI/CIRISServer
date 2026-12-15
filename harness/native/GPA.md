# The passive-observer report (`gpa.py`)

Release 0.7.1 turns on shaped links (cover traffic) and onion routing. The claim
to test is that a **global passive adversary** cannot read a node's load or
match its flows. That adversary sees every link's timing and byte volume and
holds no keys. `harness/native/gpa.py` reads a harness run's wire log and
ground truth and says, check by check, what that observer learns. It runs no
nodes and gives the same answer every time on the same files.

    python3 -m harness.native.gpa <work>                  # compact table; exit 0 PASS, 1 FAIL, 3 INSUFFICIENT
    python3 -m harness.native.gpa <work> --json           # the whole report
    python3 -m harness.native.gpa <work> --param settle_s=10 --param 'compromised=["r1","r5","r9"]'
    python3 -m harness.native.gpa export <work> out.npz   # series for an offline learned attacker
    python3 -m unittest harness.native.tests.test_gpa     # known-answer tests (about 40 s)
    python3 -m harness.native.gpa_synth sweep --kind link --seeds 200   # false alarms on clean traces

In a scenario, put the `gpa_report` stage (`ext/gpa_scenarios.py`) after the
traffic stages. It writes `<work>/gpa.json` and emits one step per check:
`gpa:<check>` for a pass, `gpa:<check>_NOT` for a failure or for insufficient
data.

## Inputs

**`<work>/wire.jsonl`** comes from `harness/native/wire.py`, one record per
forwarder event:
`{"t","m","link","src","dst","dir":"fwd"|"rev","proto","side":"in"|"out","ev","n"}`.
A *stream* is one link, one direction, one side. The sender of a `fwd` stream
is `src`, and of a `rev` stream `dst`. Cover checks read `side: "in"`, where
the bytes leave the sender. End-to-end checks read a node's egress on `"in"`
and its ingress on `"out"`. Times are the monotonic `m`, moved onto the unix
clock by the median of `t - m`, so wall-clock steps do not distort gaps.
**On TCP a record is one `recv()` chunk, not a packet.** The checks that
decide use windowed byte volume and event timing. Record sizes are a
secondary signal.

**`<work>/truth.jsonl`** comes from `harness/native/truth.py` (`Truth(work)`),
with `t` in unix seconds:

| record | fields | used by |
|---|---|---|
| `phase` | `name`: `idle`, `busy`, `saturated`, any other name, or `end` | cover checks (phases are compared by name; `end` closes the last) |
| `send` | `id`, `src` node, `dst` node or room, `n` payload bytes | everything end to end |
| `recv` | `id`, `src` (the sender), `dst` = **the node that received it**, `n` | everything end to end (one per receiving node) |
| `hop` | `id`, `layer` 1..3, `relay` | paths (optional, when a node exposes its path) |
| `layers` | `layers`: `[[layer-1 relays], [layer 2], [layer 3]]` | paths (optional; otherwise read from the hops) |
| `shape` | `link` (`dialer>listener`), `class`, optional `rate` B/s | rate, timing, window sizing |
| `param` | `name`, `value`: `mix_mean_s` and `hops` give the observer a Gamma delay model | anonymity |

## Verdicts and false alarms

Every scope (a link direction, a phase pair, a sender, a layer) gets a verdict:
**PASS**, **FAIL**, **INSUFFICIENT** (too little data to judge; never a pass),
**INFO** (reported, not judged) or **N/A** (the run has nothing for this check).
A check's verdict is its worst scope's verdict, ranked FAIL, then
INSUFFICIENT, then PASS. The run's verdict ignores secondary checks.

Each check sets its false-alarm rate per run to `alpha` = 0.01: every test it
makes runs at `alpha / m`, where m counts that check's tests across all its
scopes (Bonferroni). Most checks also require an **effect size** before they
fail, because large samples make tiny differences "significant". A **pass**
also requires a sufficient **sample**: the check states the smallest effect it
could have detected. If that effect is larger than the pass threshold, the
result is INSUFFICIENT.

Measured false alarms on clean synthetic traces (perfect Poisson cover,
exponential mixing), 200 seeds each:

| check | false alarms (FAIL) on 200 clean traces | trace |
|---|---|---|
| cover_volume | 1 (0.5 %) | link: 6 links, 12 directions, 10 min each of idle / busy / saturated, `server` class |
| cover_timing | 0 | link |
| cover_rate | 0 | link |
| cover_load_predictor | 0 (it was 3 in 16 with 5-fold CV; see below) | link |
| cover_record_size | 0 | link |
| flow_match | 0 | mesh: 6 clients, 3 layers of 3 relays, 5 min idle + 15 min busy + 15 min saturated |
| intersection | 0 | mesh |
| anonymity_message | 0 | mesh |
| paths_uniform | 0 | mesh |
| paths_compromise | 0 | mesh |
| costs_delivery | 0 | mesh |

On the mesh trace `flow_match` is INSUFFICIENT at k = 300 in every seed.
Seven segments of five minutes give about 150 true flows, and the rank test
needs about 170. The other three k values pass. The sweep takes about 2 and
5 minutes: `python3 -m harness.native.gpa_synth sweep --kind link|mesh --seeds 200`.

## The checks

### Cover, per shaped link direction (`side: in`)

| check | statistic | fails when | passes only when |
|---|---|---|---|
| `cover_volume` | bytes per window (1, 5, 30 s), each pair of phases: Welch t on 1 s means, KS at each window size | p < α/m **and** the mean differs by more than 5 % (relative to the larger), or KS D > 0.10 | the sample could detect a 15 % mean difference (80 % power) |
| `cover_timing` | gaps between events, with records under 5 ms apart merged into one event (TCP chunking); KS against the exponential at the fitted rate per phase; two-sample KS between phases; CV reported; KS against the nominal cell rate reported only | p < α/m **and** D > 0.05 | every phase has at least 50 gaps |
| `cover_rate` | byte rate per phase ÷ (class rate × 1.1536) with a 1−α/m interval | the interval lies outside 1 ± 0.15 | the interval lies inside 1 ± 0.15 |
| `cover_load_predictor` | windows of about 5 cells; features: bytes, records, events, gap mean, sd and maximum, mean and maximum record size; logistic regression and a best-single-threshold rule; idle versus loaded; two time-blocked halves, each scored by a model trained on the other | balanced accuracy ≥ 0.55 with p < α/m against chance | the sample could detect a balanced accuracy of 0.60 |
| `cover_record_size` | chi-square between idle and loaded record-size histograms | p < α/m and Cramér's V > 0.10 | (secondary on TCP; primary on UDP) |

The 1.1536 is (1400 + 25 seal + 107 header + 83 proof) / 1400. The proof
travels on the reverse direction, so the factor holds when both directions run
at one rate. It is the parameter `overhead`.

The load predictor is the direct test of "its load cannot be read from the
wire". The obvious 5-fold cross-validation was tried and rejected. Its
pooled accuracy is overdispersed under the null: on shuffled windows the
measured sd was 0.022, against 0.018 for a binomial. That made it fail about
one clean run in six. With two halves, the variance of the average of the two
halves' accuracies is at most one half's binomial variance (Cauchy-Schwarz),
and the p-value uses that bound. On shuffled windows the measured sd is 0.013
to 0.015, under the bound of 0.018.

`settle_s` (5 s) is cut from the start of each phase, so a queue built in one
phase and draining in the next is not counted as a leak. A queue that takes
longer than that to drain is a leak, and the checks report it as one.

### End to end

**`flow_match`** (MixMatch-style reporting). Each endpoint (any node that
sends or receives in the truth) has an egress series, the sum of its streams
as sender, and an ingress series, the sum of its streams as receiver, in 1 s
bins. A *flow* is one sender over one segment of k bins, with k = 10, 30, 100
or 300 observations. A pair (sender, candidate receiver) is positive if the
sender sent a message to that receiver in the segment. Two matchers score
every candidate:

- **ncc**: the maximum Pearson correlation over lags from 0 to the 95th
  percentile of true delays;
- **burst**: a statistical baseline. It takes the share of the sender's
  top-5 % bins that are followed, within the lag, by an exceedance of the
  receiver's top-5 % level, minus the receiver's baseline rate of such
  windows.

For each k and matcher the check reports the **true receiver's normalised
rank** among the candidates (0 is best, 0.5 is chance) with a z-test against
chance, and the top-1 rate against 1/C. When there are at least 10/FPR
negatives and 30 positives, it also reports **TPR at FPR 0.1 and 0.01** with
Wilson intervals. Otherwise it says the rate is not available and the rank
stands in. A 15-node mesh has few pairs, so at FPR 0.01 the rank is often the
only honest number. The check fails when the mean rank is below 0.40 at
p < α/m, or when TPR exceeds FPR by 0.10 at p < α/m. It is INSUFFICIENT when
there are fewer than 10 positives, or when the positives could not reveal a
mean rank of 0.40.

**`intersection`** (statistical disclosure). Rounds are 10 s long. A
receiver's activity in a round is its ingress bytes in the round plus the
delay lag, z-scored across all rounds. For each sender, the score of each
candidate is the mean activity over the sender's send rounds minus the mean
over all other rounds. The score is followed round by round, and the check
reports `rounds_to_converge`: from which round on the true partner (the
sender's most frequent receiver) stays the top candidate. The check fails if
the partner is on top at the end with z > z(α/#senders). The variance is taken
as twice the iid value, because adjacent rounds share the lag tail. The
smallest extra ingress per round that would have been detected is reported in
bytes. With full cover the partner never converges.

**`anonymity_message`** (Díaz/Serjantov entropy). For each delivered message,
the observer's posterior over senders is built from every send within the
largest observed delay before the receipt. Each send is weighted by the delay
density: the empirical delay histogram, or Gamma(hops, mix_mean) when the
truth declares both. The check reports the entropy in bits (median, mean, p5)
beside log2 of the number of senders, so the ceiling a small mesh imposes is
visible. It fails if the median is under 1 bit. **This observer knows every
send time.** Cover traffic denies that knowledge, so the figure measures what
mixing alone gives. It is a lower bound on the anonymity of the whole system,
not an estimate of it.

**`anonymity_client`** (MOCHA / "When Mixnets Fail": per client over time). For
each receiver, the per-message posteriors of everything it received are
multiplied, with a floor of 1e-3 per factor. The check reports the rank and
posterior of the receiver's main correspondent and the entropy left; a
posterior above 0.9 at rank 1 is reported as exposed. INFO only. It shows how
per-message entropy overstates anonymity when one relationship repeats.

### Paths (when nodes expose `hop` records)

**`paths_uniform`**: a chi-square test per layer that relay choice is
uniform. It fails at p < α/#layers when some relay's share deviates from
1/k by more than 25 %. It reports the smallest Cohen's w the sample could
detect; a relay chosen twice as often as its two peers is w = 0.35. It is
INSUFFICIENT under 5 hops per relay.

**`paths_compromise`**: for a compromised set (`compromised`: names, or a
fraction, by default 1/3 of the relays; every subset of that size if there
are at most 300, else 300 sampled), the check counts the messages whose whole
path is adversarial and compares the count with the closed form for uniform
choice, p_C = Π_layer |C ∩ L| / |L|. It reports the per-client probability of
at least one such message after 1, 3, 10 … messages (observed and closed
form), and the volume at which that probability reaches 50 % and 99 %. That
growth with volume is the "When Mixnets Fail" result, and with uniform choice
it is expected. The check fails only when some set sees whole paths more than
1.5 times as often as uniform choice predicts at p < α/#sets.

### Costs

`costs_latency`: p50, p95 and p99 of receipt time minus send time (INFO).
`costs_overhead`: wire bytes on the sender side over payload bytes sent
(INFO). `costs_delivery`: delivered over sent with a Wilson interval; it fails
if the upper bound is under 0.95.

## What a pass does and does not prove

- A pass on a 15-node mesh shows that **the mechanism** holds in this
  build: links do not change with load, timing is Poisson, paths are uniform,
  and flows do not match at this scale. It is **not** a measure of anonymity
  at scale. Entropies are capped at log2(15) ≈ 3.9 bits, and a matcher's FPR
  at 1e-2 needs more pairs than a small mesh has.
- A pass covers only what the forwarders saw. Links outside the forwarders
  (loopback shortcuts, bulk over its own unshaped link, which the design
  accepts) are not judged. Check that wire.py wraps every link you mean to
  test.
- A pass is relative to these observers: windowed statistics, a logistic
  classifier, a threshold rule, correlation and disclosure scoring. A deep
  model can find what these miss; MixMatch's deep model beat its statistical
  baseline (0.6 against 0.47 TPR at FPR 1e-2 after 100 observations on Nym).
  `export` writes the series for such a model to be trained offline.
- TCP records are chunks, so a record-size FAIL on TCP is a lead to follow,
  not a finding.

## How the numbers map to the papers

- **MixMatch** (PoPETs 2024): `flow_match` reports TPR at FPR 1e-1 and 1e-2 as
  a function of observations (k bins of 1 s; their "observations" are packets
  or windows of a flow). `burst` stands in for their statistical baseline and
  `ncc` is the plain correlation; the deep model is left to `export`.
- **MOCHA** (ePrint 2025/861) and **When Mixnets Fail** (NDSS 2026):
  `anonymity_client` measures per client over time, and `paths_compromise`
  gives the probability of at least one fully compromised path as volume
  grows, observed and in closed form.
- **Díaz / Serjantov**: `anonymity_message` entropy in bits beside log2 n.
- **Statistical disclosure / intersection** (Danezis): `intersection`, with
  rounds-to-converge.
- **Cost** (MiXiM, Piotrowska's simulator): `costs_*`.

## What a harness run must provide

Numbers below are for the default α = 0.01 per check, a mesh of about 60
shaped link directions, and 80 % power. A run that falls short gets
INSUFFICIENT, not a pass.

| check | needs |
|---|---|
| cover_volume | each phase long enough that a 15 % volume change is detectable: about **8 min** per phase at `server` (5 cells/s), 20 min `home`, 40 min `phone-wifi`, 2.7 h `phone-cellular`, under 2 min `seat`, plus `settle_s`. Formula: T ≈ 2·(z/0.15)²/λ seconds, with λ = cells/s and z ≈ 5.2 for 720 tests. |
| cover_load_predictor | about 400 idle windows of 5 cells and twice as many loaded: about **7 min idle** and 14 min loaded at `server`, 17 min idle at `home` |
| cover_timing | 50 gaps per phase (seconds at any class); KS resolves D ≈ 0.045 at 3,000 gaps |
| cover_rate | `shape` records in the truth for each link, else N/A |
| flow_match | about **170 true flows per k** for the rank test with 15 endpoints (C = 14), and for rates ≥ 30 positives and ≥ 100 (FPR 0.1) or 1,000 (FPR 0.01) negatives. At k = 300 (5 min segments) that is about 10 senders × 3 partners × 6 loaded segments: 30 min of loaded phases. Smaller k needs less. |
| intersection | per sender ≥ 20 rounds of 10 s with a send, and ≥ 20 without; so ≥ 20 messages per sender spread over ≥ 200 s, and a run of ≥ 400 s plus the delay lag |
| anonymity_* | ≥ 20 deliveries; several senders sending in overlapping windows (one sender means 0 bits by construction) |
| paths_uniform | `hop` records; ≥ 5 hops per relay; about 140 messages to see one relay at 2× its peers among 3, about 430 for 1.5× |
| paths_compromise | ≥ 20 complete paths |
| costs_delivery | ≥ 20 sends |

Phases must be marked by name. Every stretch that is idle must be named
`idle`, and loaded stretches any other name (`busy`, `saturated`). The load
predictor compares `idle` with all other phases together.

## Synthetic known answers

`gpa_synth.py` builds a mixnet trace with clients, relays in three layers,
Poisson cover at the class rate, 83 B proofs on the reverse direction, and 10 %
of cells split into two TCP chunks. Messages take one uniformly chosen relay
per layer, with an exponential wait for the next cell on every link and an
Exp(2 s) mix delay at every relay. The tests inject one leak at a time and
assert the check that must catch it:

| leak (one at a time) | caught by | caught in 20 seeds | margin (seed 21, from the unit test) |
|---|---|---|---|
| rate ×1.3 under load | cover_volume | 20/20 | mean difference 0.26 against the 0.05 threshold; 24 of 36 phase pairs |
| no cover while idle | cover_volume (also rate, load predictor) | 20/20 | mean difference 1.00; KS D = 1.0 |
| fixed-interval cells under saturation | cover_timing | 20/20 | KS D 0.29 to 0.59 against 0.05; every direction |
| 20 KB messages straight through, no mixing | flow_match (also anonymity_message) | 20/20 | mean rank 0.32 (chance 0.5, fails under 0.40); 6 of 8 (k, matcher) scopes |
| cover on only some links | cover_load_predictor (also cover_volume) | 20/20 | balanced accuracy ≥ 0.64 (fails at 0.55); only the four uncovered directions fail |
| one relay chosen 2× its peers | paths_uniform | 20/20 | chi² 88, p 7e-20; share deviation 0.42 against 0.25 |
| one sender always to one receiver, partial cover | intersection | 20/20 | partner z 5.6 against 2.9; on top from round 6 of 104 |
| 1,200 B datagrams under load (UDP) | cover_record_size | 20/20 | Cramér's V ≥ 0.35 against 0.10 |

Reproduce with `python3 -m harness.native.gpa_synth leaks --seeds 20`.
