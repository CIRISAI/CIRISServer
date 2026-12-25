#!/bin/bash
# TEST ONLY: what goes between the nodes on this machine is lost, late or slow; the apps' own way to their node is not.
# lossy.sh "<netem words>": a node's mesh port is the one it was started with (`--listen <address>:<port>`).
set -u
sudo tc qdisc replace dev lo root handle 1: prio bands 4 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
sudo tc qdisc replace dev lo parent 1:4 handle 40: netem $1 limit 20000
seen=" "
while true; do
  for p in $(pgrep -af -- '--listen' | grep -oE -- '--listen [0-9.]+:[0-9]+' | grep -oE '[0-9]+$' | sort -un); do
    case "$seen" in *" $p "*) continue;; esac
    seen="$seen$p "
    for way in dport sport; do sudo tc filter add dev lo parent 1: protocol ip prio 1 u32 match ip $way "$p" 0xffff flowid 1:4 && echo "lossy: $way $p"; done
  done
  sleep 0.5
done
