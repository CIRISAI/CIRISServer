#!/bin/bash
# TEST ONLY: every node on this machine sends over a line of its own.
# uplink.sh <node> "<netem words>" <mesh port> <pid>: what process <pid> sends goes through netem of its own; what it
# answers its app (read API = mesh port + 1) does not. Known by the process, not by the port: a node dials others from any port.
set -eu
node=$1; line=$2; port=$3; pid=$4
exec 9>/tmp/uplink.lock; flock 9
if [ ! -e /tmp/uplink.n ]; then
  echo 0 > /tmp/uplink.n
  sudo ip link set lo mtu 1500
  sudo ethtool -K lo gso off tso off gro off > /dev/null 2>&1 || echo "large pieces stay on"
  sudo tc qdisc replace dev lo root handle 1: prio bands 16 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
fi
if [ ! -d "/sys/fs/cgroup/line-$node" ]; then
  n=$(($(cat /tmp/uplink.n) + 1)); echo "$n" > /tmp/uplink.n
  sudo mkdir "/sys/fs/cgroup/line-$node"
  sudo iptables -t mangle -A OUTPUT -o lo -m cgroup --path "line-$node" -p tcp --sport $((port + 1)) -j RETURN
  sudo iptables -t mangle -A OUTPUT -o lo -m cgroup --path "line-$node" -j MARK --set-mark "$n"
  band=$(printf '%x' $((n + 3)))
  sudo tc qdisc replace dev lo parent "1:$band" handle "$((n + 40)):" netem $line
  sudo tc filter add dev lo parent 1: protocol ip prio 1 handle "$n" fw flowid "1:$band"
  echo "uplink: $node has line $n" >> /tmp/uplink.log
fi
echo "$pid" | sudo tee "/sys/fs/cgroup/line-$node/cgroup.procs" > /dev/null
