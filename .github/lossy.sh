#!/bin/bash
# TEST ONLY: what goes between the two nodes on this machine is lost, late or slow, EACH WAY BY ITSELF, as two uplinks;
# the apps' own way to their node is not touched. lossy.sh "<netem words>": the ports are the ones the nodes were started with.
set -u
sudo ip link set lo mtu 1500
sudo ethtool -K lo gso off tso off gro off > /dev/null 2>&1 || echo "large pieces stay on"
sudo tc qdisc replace dev lo root handle 1: prio bands 5 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
sudo tc qdisc replace dev lo parent 1:4 handle 40: netem $1
sudo tc qdisc replace dev lo parent 1:5 handle 50: netem $1
# lossy.sh "<words>" "<other words>" <s>: <s> seconds into the call the line is another one, for 25 s
if [ -n "${2:-}" ]; then (
  until grep -aqs "call joined" "$RUNNER_TEMP"/w/p00/node.log; do sleep 0.5; done
  sleep "$3"; for h in 4 5; do sudo tc qdisc change dev lo parent "1:$h" handle "${h}0:" netem $2; done; echo "$(date -u +%H:%M:%S.%3N) the line is now: $2"
  sleep 25; for h in 4 5; do sudo tc qdisc change dev lo parent "1:$h" handle "${h}0:" netem $1; done; echo "$(date -u +%H:%M:%S.%3N) the line is again: $1"
) & fi
seen=" "; to=4; from=5
while true; do
  for p in $(pgrep -af -- '--listen' | grep -oE -- '--listen [0-9.]+:[0-9]+' | grep -oE '[0-9]+$' | sort -un); do
    case "$seen" in *" $p "*) continue;; esac
    seen="$seen$p "
    sudo tc filter add dev lo parent 1: protocol ip prio 1 u32 match ip dport "$p" 0xffff flowid 1:$to
    sudo tc filter add dev lo parent 1: protocol ip prio 1 u32 match ip sport "$p" 0xffff flowid 1:$from
    echo "lossy: port $p"; t=$to; to=$from; from=$t
  done
  sleep 0.5
done
