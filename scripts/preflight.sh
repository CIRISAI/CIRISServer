#!/usr/bin/env bash
# Run what CI runs, before pushing — in parallel.
#
# WHY THIS EXISTS
#
# v0.5.158 went to main with three reds, and all three were the same mistake:
# something NEAR the CI command was run instead of the CI command.
#
#   tests/release_gates/ladder.rs:1264  rustfmt   — never ran `cargo fmt --check`
#   tests/trace_round_e2e.rs:737        clippy    — ran clippy WITHOUT --features
#                                                   test-anchor; the unused import
#                                                   is invisible without it
#   tests/blocked_upstream_gate.rs:218  windows   — HOME is unset there
#
# None was a hard bug. All three were free to find. The cost was not the fixes —
# it was that a red ci.yml run blocked the iOS release asset, because the harvest
# job waits on CI. A formatting nit deleted a 58 MiB artifact from the release.
#
# WHY IT IS PARALLEL, AND WHY THAT IS NOT JUST SPEED
#
# A preflight nobody runs is worth nothing, and the thing that stops people
# running one is the wall clock. Serially these checks are dominated by CARGO
# FEATURE THRASH: default, `python` and `test-anchor` produce different build
# fingerprints, so a shared target dir rebuilds the world every time the lane
# changes — the same crates, three times, in sequence.
#
# So each feature set gets its OWN target dir. That removes the thrash AND the
# build lock that would otherwise serialize the lanes no matter how they were
# launched (cargo holds an exclusive lock on a target dir for a whole command —
# backgrounding alone buys nothing). Costs disk, returns wall clock.
#
#   lane 1  default features    target/pf-default
#   lane 2  --features python   target/pf-python
#   lane 3  --features anchor   target/pf-anchor
#   lane 4  no build at all     — fmt, evidence, localization, version
#
# DRIFT
#
# These commands are duplicated from .github/workflows/ci.yml, and a duplicate
# that can drift is worth less than no duplicate: it would keep reporting green
# about a CI that had moved on. `gate0_preflight_runs_what_ci_runs` in
# tests/release_gates/ladder.rs asserts every cargo command in ci.yml's fmt and
# clippy-test jobs appears here. Platform-only legs (ios, macOS) are named in
# that gate's allow-list — a skip written down is a decision; a silent one is a
# gap nobody knows they have.
#
#   ./scripts/preflight.sh            # everything
#   ./scripts/preflight.sh --fast     # skip the slow test-anchor round-trip
#   PF_SEQUENTIAL=1 ./scripts/preflight.sh    # one lane at a time (low disk)
set -uo pipefail
cd "$(dirname "$0")/.."

FAST=0
[ "${1:-}" = "--fast" ] && FAST=1
SEQUENTIAL="${PF_SEQUENTIAL:-0}"

LOG=$(mktemp -d)
trap 'rm -rf "$LOG"' EXIT
START=$SECONDS

# ── Stale-lane prune ──────────────────────────────────────────────────────
# Each lane keeps its own target dir, which is what buys the parallelism. The
# cost nobody sees: a SUBSTRATE REPIN invalidates all of them at once, and the
# old artifacts are not reclaimed — cargo keeps them keyed by the previous
# fingerprint. Four repins in one session grew target/pf-default to 58 GB and
# took the disk to 88%, at which point preflight started dying with no output,
# which reads as a harness bug rather than a full disk.
#
# So: if the substrate pins have moved since these dirs were built, drop them.
# The rebuild costs ~4 minutes; not noticing costs a debugging session.
PIN_STAMP=$(grep -ohE 'tag = "v[0-9.]+"' Cargo.toml crates/*/Cargo.toml 2>/dev/null \
              | sort | md5sum | cut -c1-12)
STAMP_FILE="target/.preflight-pins"
if [ -d target ] && [ "$(cat "$STAMP_FILE" 2>/dev/null)" != "$PIN_STAMP" ]; then
  stale=$(du -sh target/pf-* 2>/dev/null | awk '{s=$1} END {print s}')
  rm -rf target/pf-default target/pf-python target/pf-anchor 2>/dev/null
  [ -n "$stale" ] && echo "preflight: substrate pins moved — dropped stale lane dirs"
fi
mkdir -p target && printf '%s' "$PIN_STAMP" > "$STAMP_FILE"

# One check: name, then the command. Output is captured per check so parallel
# lanes do not interleave into an unreadable stream.
declare -a NAMES=() STATUS=()
check() {
  local name="$1"; shift
  local slug=${name//[^a-zA-Z0-9]/_}
  if "$@" >"$LOG/$slug.out" 2>&1; then echo "0" >"$LOG/$slug.rc"; else echo "1" >"$LOG/$slug.rc"; fi
}

# A lane is a sequence of checks sharing one target dir. Lanes run concurrently;
# checks inside a lane run in order, because they contend for that dir's lock.
lane() {
  local tgt="$1"; shift
  # An EMPTY CARGO_TARGET_DIR is not "unset" — cargo rejects it outright, and
  # `cargo fmt` reports that by printing its full usage text with the actual
  # reason on the line above, which reads as a malformed command rather than a
  # bad environment. Lane 4 builds nothing and wants no target dir at all.
  if [ -n "$tgt" ]; then export CARGO_TARGET_DIR="$tgt"; else unset CARGO_TARGET_DIR; fi
  while [ $# -gt 0 ]; do
    local name="$1" cmd="$2"; shift 2
    check "$name" bash -c "$cmd"
  done
}

# ── The client install runs BEFORE any lane, not inside one ──────────────────
#
# It was the first check in lane 1. Lanes run CONCURRENTLY, and lane 4's
# localization guard imports `ciris_client` immediately — so on a machine where
# the package is absent, the guard could fail while the install it needs was
# still running in another lane. Ordering within a lane says nothing about
# ordering across them, and putting a shared prerequisite in one lane makes it
# look sequenced when it is not (Codex on #489).
#
# Sequential here and unconditional: it is idempotent, and a few seconds costs
# less than a race that reproduces once in ten runs.
echo "preflight: installing the pinned ciris-client (shared prerequisite)"
if ! python3 tools/client_pin.py --install; then
  echo "preflight: FAILED to install the pinned ciris-client — the localization guard" >&2
  echo "  and two Rust suites resolve their bundle through it and would report a" >&2
  echo "  zero-denominator pass. Refusing to run lanes that cannot be trusted." >&2
  exit 1
fi

echo "preflight: 4 lanes, $( [ "$SEQUENTIAL" = 1 ] && echo sequential || echo parallel )"

# `cargo test` runs `admin_ops` and `mesh_config_consumers`, which resolve the
# localization bundle through the INSTALLED `ciris-client` (CIRISServer#471 —
# the bundle is a package artifact now, not a path in this tree) and fail HARD
# when it is absent rather than skipping. Same step, same reason, as ci.yml's
# clippy-test job; gate0 asserts the two lists agree.
L1=( "clippy"              "cargo clippy --all-targets -- -D warnings"
     "tests"               "cargo test"
     "tests-lens-core"     "cargo test -p ciris-lens-core --lib"
     "noise-floor"         "cargo test --test noise_floor -- --nocapture" )
# The genesis checks default to `sqlite::memory:`, so running them bare here
# would duplicate the `tests` lane and prove nothing about Postgres. The wrapper
# supplies a database (yours via CIRIS_TEST_DSN, else a throwaway container) and
# REFUSES if it cannot — a skip that prints ok is how CIRISServer#381 shipped.
if [ "$FAST" = "0" ]; then
  L1+=( "genesis-postgres" \
        "scripts/with_test_postgres.sh cargo test --test release_gates trust_root -- --test-threads=1" )
fi

L2=( "clippy-python"       "cargo clippy --lib --features python -- -D warnings" )

L3=( "clippy-test-anchor"  "cargo clippy --all-targets --features test-anchor -- -D warnings" )
if [ "$FAST" = "0" ]; then
  # What ci.yml's test job runs since 0.6.12 (CIRISServer#997): the library's
  # unit tests and the named suites that pass against persist 62.
  L3+=( "named-suites" \
        "cargo test --no-fail-fast --features test-anchor --lib --test oauth_surface_shapes --test claimed_node_restarts --test owner_is_the_identity --test registry_builds --test claim_keeps_one_first_key_record --test routes_897_v62 --test ceremony_pipeline --test ceremony_seat --test trust_root_shipped --test memory_timeline --test add_device_v62 --test self_manifest --test reset_ends_ownership --test accord_reads --test contact_acceptance_v077 --test leaving_never_fails --test peer_block_v62 --test peer_block_gate_v62 --test peer_block_held_invitation_v62 --test room_moderation_v62 --test key_open_totals --test key_open_delay --test mesh_stop_is_bounded --test claim_v62 --test folded_health --test login_identifier --test setup_first_run --test chat_pair_two_node_v62 --test rooms_private_two_node_v62 --test public_invite_on_a_second_device --test connect_requests_v077 --test lists_are_read_once --test accord_halt_status_v62 --test one_chat_v078" )
  # The ceremony tool's own tests, in its own workspace (CIRISServer#1045).
  L3+=( "genesis-ceremony" \
        "cargo test --manifest-path tools/genesis-ceremony/Cargo.toml" )
  L3+=( "trace-round" \
        "cargo test --features test-anchor --test trace_round_e2e --test final_genesis_dry_run --test contact_key_pull_e2e --test anchor_block_verifies" )
  # The 0.6 native mesh on a PRODUCTION binary (FSD/SERVER_0_6_HARNESS.md):
  # canonical + two people, claim, a pair room both ways, a call, as ci.yml runs it.
  L3+=( "native-mesh" \
        "cargo build --bin ciris-server && ciris-harness server call --binary target/debug/ciris-server --work \"\${TMPDIR:-/tmp}/ciris06-call\"" )
fi

# Lane 4 builds nothing, so it needs no target dir and always runs alongside.
L4=( "rustfmt"             "cargo fmt --all --check"
     # Reads Cargo.lock and the advisory db; builds nothing.
     "cargo-deny"          "cargo deny --log-level warn --all-features check"
     "evidence"            "python3 tools/check_evidence.py"
     # The #38 ratchet. Lives here with the other python guards rather than in a
     # cargo lane: it builds nothing, so it costs a subprocess. The ceiling must
     # match ci.yml — a preflight that passes what CI fails is worse than no
     # preflight, because it teaches people to trust it.
     # 48 -> 49 (CIRISServer#632): the NODE key's own trust-root acceptance on a split install
     # (mesh_genesis::accept_trust_root_as_node_key) — edge's serve gate (leg B) reads the wire key.
     "cohort-scope"        "python3 tools/audit_cohort_scope_callers.py --max-federation 56"
     # The shipped routes table against the tree (it was stale in the 0.6.11 wheel).
     "routes-table"        "python3 tools/gen_routes.py --check"
     "localization"        "python3 tools/check_server_localization.py --strict"
     # Pure python over synthetic Mach-O headers — it needs no iOS toolchain and
     # no device, so it belongs here rather than in the gate's PLATFORM_ONLY
     # exemption. It is the check that a wheel's PEP 730 tag matches the binary
     # inside it, on the one platform where nothing in CI ever loads the
     # artifact (CIRISServer#532).
     "ios-wheel-tags"      "python3 tools/check_ios_wheel.py --self-test"
     # The CSD/4 catalogue model (FSD/CSD4.md §7), as ci.yml runs it: no binary.
     "csd4-deps"           "python3 -m pip install --quiet pyyaml pytest"
     "csd4-evaluate"       "python3 -m harness.csd4 evaluate"
     "csd4-model"          "python3 -m pytest -q harness/csd4/test_model.py"
     "ceremony-pins"       "python3 tools/check_genesis_ceremony_pins.py"
     # The build registration tool and its workflow (CIRISServer#1091), as ci.yml runs them.
     "register-builds"     "python3 -m pytest -q tests/python/test_register_builds.py tests/python/test_register_builds_keeps_the_key_apart.py"
     "release-gates"       "CARGO_TARGET_DIR=target/pf-default cargo test --test release_gates -- --skip gate_no_substrate_rev_pin_at_release"
     # Red by design while a pin is a commit, not a tag: run on its own, as CI does.
     "release-no-rev-pin"  "CARGO_TARGET_DIR=target/pf-default cargo test --test release_gates gate_no_substrate_rev_pin_at_release"
     # The boundary gates are `#[ignore]`d — correctly, since they reach the
     # network — so `cargo test` skips them and nothing ran them until CI grew a
     # step. A gate nothing runs is a gate that cannot fail, which is the defect
     # this ladder was rebuilt to end. Advisory here as in CI: they answer
     # questions about the WORLD, and each reports BLOCKED rather than passing
     # when it cannot be evaluated.
     "client-wheel"        "CARGO_TARGET_DIR=target/pf-default cargo test --test release_gates -- --include-ignored gate_pinned_client_offers_a_non_desktop_wheel"
     "boundary-advisory"   "CARGO_TARGET_DIR=target/pf-default cargo test --test release_gates -- --include-ignored gate_registry_surface_present gate_peer_nodes_on_the_shipping_floor || true" )

if [ "$SEQUENTIAL" = "1" ]; then
  lane target/pf-default "${L1[@]}"
  lane target/pf-python  "${L2[@]}"
  lane target/pf-anchor  "${L3[@]}"
  lane ""                "${L4[@]}"
else
  lane target/pf-default "${L1[@]}" &
  lane target/pf-python  "${L2[@]}" &
  lane target/pf-anchor  "${L3[@]}" &
  lane ""                "${L4[@]}" &
  wait
fi

# ── report ────────────────────────────────────────────────────────────────
FAILED=(); RAN=0
for f in "$LOG"/*.rc; do
  [ -e "$f" ] || continue
  RAN=$((RAN+1))
  name=$(basename "$f" .rc)
  if [ "$(cat "$f")" != "0" ]; then FAILED+=("$name"); fi
done

for n in "${FAILED[@]}"; do
  printf '\n\033[31m── FAILED: %s\033[0m\n' "$n"
  tail -30 "$LOG/$n.out" | sed 's/^/    /'
done

printf '\n\033[1m%d check(s) run in %ds, %d failed\033[0m\n' "$RAN" "$((SECONDS-START))" "${#FAILED[@]}"

# A zero denominator is the error, not a pass — the same rule the release ladder
# applies to itself. If nothing ran, something is wrong with this script.
if [ "$RAN" -eq 0 ]; then
  printf '\033[31mpreflight ran ZERO checks — that is a failure, not a pass\033[0m\n'
  exit 1
fi
if [ "${#FAILED[@]}" -gt 0 ]; then
  printf '\033[31m  %s\033[0m\n' "${FAILED[@]}"
  exit 1
fi
printf '\033[32mpreflight clean — safe to push\033[0m\n'
