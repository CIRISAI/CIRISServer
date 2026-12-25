#!/bin/bash
# TEST ONLY: what goes between the nodes on this machine is lost, late or slow; the apps' own way to their node is not.
# lossy.sh "<netem words>": the nodes' mesh ports are found as they open (a node's read API is its mesh port + 1).
set -u
sudo tc qdisc replace dev lo root handle 1: prio bands 4 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
sudo tc qdisc replace dev lo parent 1:4 handle 40: netem $1 limit 20000
declare -A done
while true; do
  ports=$(sudo ss -Hltnup | grep -E '"(new|old)"' | grep -oE ':[0-9]+ ' | tr -d ': ' | sort -un)
  for p in $ports; do
    grep -qx $((p + 1)) <<<"$ports" || continue
    [ -n "${done[$p]:-}" ] && continue; done[$p]=1
    for way in dport sport; do sudo tc filter add dev lo parent 1: protocol ip prio 1 u32 match ip $way "$p" 0xffff flowid 1:4; done
    echo "lossy: port $p"
  done
  sleep 0.5
done
