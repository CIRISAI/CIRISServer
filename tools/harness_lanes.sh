#!/usr/bin/env bash
# Run the native harness scenarios in parallel lanes, each lane in its own port
# band (HARNESS_PORT_LO/HI, ciris_harness/server/mesh.py in CIRISHarness), then the scenarios that
# measure time, memory or CPU one at a time with the box otherwise quiet.
#
# usage: tools/harness_lanes.sh BINARY OUTDIR [LANES]
#   BINARY  the ciris-server to run
#   OUTDIR  one <scenario>.out and w-<scenario>/ per scenario, summary.txt
#   LANES   parallel lanes (default 4, at most 4)
# Needs `ciris-harness` (CLAUDE.md says how to install it); CIRIS_HARNESS names another one.
#
# Bands: 4600-4799, 4900-5099, 5300-5499, 5500-5699 (prod_churn keeps
# 4800-4899; the CIRISHarness native provider keeps 5100-5299).
# Each scenario still goes through cargo_guard.sh (grace's scheduler), so the
# box's memory floor holds whatever the lane count.
set -u
BIN="${1:?binary}"; OUT="${2:?outdir}"; LANES="${3:-4}"
[ "$LANES" -ge 1 ] && [ "$LANES" -le 4 ] || { echo "LANES is 1 to 4" >&2; exit 2; }
REPO="$(cd "$(dirname "$0")/.." && pwd)"
mkdir -p "$OUT"
BANDS=("4600 4799" "4900 5099" "5300 5499" "5500 5699")

# Measured alone, last: their verdicts read rates, memory or CPU.
SOLO="seat_peer_memory relay_cost add_device_then_contact"
# Everything else, longest first (secs from the 0.6.13 serial run), so the
# lanes finish together.
PARALLEL="direct_after_accept_by_id direct_after_accept link_flap direct_after_accept_unannounced
invite_restart call_restart contact_request_away call_again add_device_later_invite codes
add_device_later_chat roll_further_key seat_gap_codes seat_gap add_device_later_rooms
add_device_pending_invite add_device_then_invite add_device_away add_device_chat add_device
contact_request_by_id contact_request_unannounced call_both_seat call3 call_both call
codes3 codes_file codes_hidden_chat contact_request_file names owner_accepts_roots
fed_claim_link claim_portable room_file share leave age traces chat contact_request
contact registry_refusals claim"

run_one() {  # scenario lo hi
  local sc="$1" lo="$2" hi="$3" t0 rc verdict fails
  t0=$(date +%s)
  # A roll scenario reads the binary it rolls to from CIRIS_HARNESS_ROLL_TO
  # (scenarios.py); here, the same one (ROLL_TO overrides).
  ( cd "$REPO" && CIRIS_HARNESS_ROLL_TO="${ROLL_TO:-$BIN}" \
      HARNESS_PORT_LO="$lo" HARNESS_PORT_HI="$hi" CIRIS_REGISTRY_BUILDS=1 \
      GRACE_SCHED_OWNER=server GRACE_SCHED_PRIORITY=critical GRACE_SCHED_PEAK_GB=3 \
      GRACE_SCHED_KIND="server harness lane" \
      timeout 1500 "$HOME/CIRISGrace/bin/cargo_guard.sh" "${CIRIS_HARNESS:-ciris-harness}" server "$sc" \
        --binary "$BIN" --work "$OUT/w-$sc" ) > "$OUT/$sc.out" 2>&1
  rc=$?
  verdict=$(grep -o '"verdict": "[A-Z_]*"' "$OUT/$sc.out" | tail -1 | cut -d'"' -f4)
  fails=$(grep -o '"step": "[^"]*_NOT[^"]*"' "$OUT/$sc.out" | cut -d'"' -f4 | sort -u | tr '\n' ' ')
  echo "$sc rc=$rc verdict=${verdict:-NONE} secs=$(( $(date +%s) - t0 )) fails=[${fails}]" >> "$OUT/summary.txt"
}

lane() {  # index, then scenarios
  local i="$1"; shift
  read -r lo hi <<< "${BANDS[$i]}"
  for sc in "$@"; do run_one "$sc" "$lo" "$hi"; done
}

t_start=$(date +%s)
# Deal the longest-first list round-robin across the lanes.
declare -a L0 L1 L2 L3
n=0
for sc in $PARALLEL; do
  case $(( n % LANES )) in 0) L0+=("$sc");; 1) L1+=("$sc");; 2) L2+=("$sc");; 3) L3+=("$sc");; esac
  n=$((n + 1))
done
pids=()
lane 0 "${L0[@]}" & pids+=($!)
[ "$LANES" -ge 2 ] && { lane 1 "${L1[@]}" & pids+=($!); }
[ "$LANES" -ge 3 ] && { lane 2 "${L2[@]}" & pids+=($!); }
[ "$LANES" -ge 4 ] && { lane 3 "${L3[@]}" & pids+=($!); }
wait "${pids[@]}"
echo "PARALLEL DONE lanes=$LANES secs=$(( $(date +%s) - t_start ))" >> "$OUT/summary.txt"
for sc in $SOLO; do run_one "$sc" 4600 4799; done
echo "LIST DONE secs=$(( $(date +%s) - t_start ))" >> "$OUT/summary.txt"
