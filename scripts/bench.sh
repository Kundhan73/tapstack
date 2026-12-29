#!/bin/bash
# Measurements, inside the container (--privileged):
#   bench.sh loss PERCENT     goodput of tapstack and Linux Reno at one loss rate, CSV
#   bench.sh cwnd FILE        trace of the congestion window over a 20 Mbit/s bottleneck
#   bench.sh speed            unshaped throughput and small-request rate
cd "$(dirname "$0")/.." || exit 1
. scripts/net.sh
bin=build/tapstack secs=${SECS:-8}
net_up

linux_server() { # the same path, with the kernel's TCP in place of tapstack
  ip netns add server
  ip link add name veth-s type veth peer name veth-x netns server
  ip addr add 10.2.0.1/24 dev veth-s; ip link set veth-s up gso_max_segs 1
  ip -n server addr add 10.2.0.2/24 dev veth-x; ip -n server link set veth-x up gso_max_segs 1
  ip -n server route add default via 10.2.0.1
  ip netns exec server sysctl -qw net.ipv4.tcp_congestion_control=reno net.ipv4.tcp_no_metrics_save=1
  dir=$(mktemp -d); truncate -s 2G "$dir/big"
  (cd "$dir" && exec ip netns exec server python3 -m http.server 80 >/dev/null 2>&1) &
}
linux_options() { ip netns exec server sysctl -qw net.ipv4.tcp_sack="$1" net.ipv4.tcp_timestamps="$1"; }
mbit() { client curl -s -o /dev/null --max-time "$secs" -w '%{size_download} %{time_total}' "$1" | awk '{printf "%.2f", $1*8/$2/1e6}'; }

case $1 in
loss)
  linux_server; $bin serve 2>/dev/null & sleep 1
  to_client delay 10ms loss "$2%" limit 10000; to_stack delay 10ms limit 10000
  for run in $(seq "${RUNS:-3}"); do
    echo "$2,tapstack,$run,$(mbit http://10.0.0.2/bytes/2000000000)"
    linux_options 0; echo "$2,linux-reno,$run,$(mbit http://10.2.0.2/big)"
    linux_options 1; echo "$2,linux-reno-sack,$run,$(mbit http://10.2.0.2/big)"
  done ;;
cwnd)
  $bin -t "$2" serve 2>/dev/null & s=$!; sleep 0.5
  to_client rate 20mbit limit 60; to_stack delay 20ms limit 10000
  secs=20; echo "goodput $(mbit http://10.0.0.2/bytes/2000000000) Mbit/s of 20"
  kill $s; wait $s ;;
speed)
  $bin serve 2>/dev/null & sleep 0.5; secs=5
  for i in 1 2 3; do echo "download $(mbit http://10.0.0.2/bytes/20000000000) Mbit/s"; done
  ping -c 2000 -i 0.002 -q 10.0.0.2 | tail -1
  t0=$(date +%s%N)
  n=$(client bash -c 'for p in 1 2 3 4; do (for i in $(seq 500); do echo "url=http://10.0.0.2/"; done | curl -sS -K -) & done; wait' | grep -c Hello)
  echo "$n small requests answered, one connection each, in $((($(date +%s%N) - t0) / 1000000)) ms" ;;
esac
kill $(jobs -p) 2>/dev/null; exit 0
