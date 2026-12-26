#!/bin/bash
# Live forwarding path (2026-12-21): sender -> r1 -> r2 -> r3 -> r4 -> sink, every hop a Linux network namespace with ip_forward=1.
# Rootless: run as   unshare -rm --net bash live_path.sh OUTDIR N   (OUTDIR holds in/*.pcap). tcpdump records what leaves each router.
# Nothing here touches the host's own network: all interfaces live inside namespaces of this user namespace and vanish when it exits.
set -euo pipefail
OUT=$(readlink -f "$1"); N=${2:-30000}; HERE=$(dirname "$(readlink -f "$0")")
mount -t tmpfs none /run && mkdir -p /run/netns
for n in s r1 r2 r3 r4 d; do ip netns add $n; ip -n $n link set lo up; done
link() { ip link add name "$2" type veth peer name "$4"; ip link set dev "$2" netns "$1"; ip link set dev "$4" netns "$3"
         ip -n "$1" addr add "$5.1/30" dev "$2"; ip -n "$3" addr add "$5.2/30" dev "$4"; ip -n "$1" link set "$2" up; ip -n "$3" link set "$4" up
         for p in "$1:$2" "$3:$4"; do ip netns exec "${p%%:*}" ethtool -K "${p##*:}" gro off gso off tso off >/dev/null 2>&1 || true; done; }
link s e0 r1 ri 10.200.1; link r1 ro r2 ri 10.200.2; link r2 ro r3 ri 10.200.3; link r3 ro r4 ri 10.200.4; link r4 ro d e0 10.200.5
for i in 1 2 3 4; do
  ip netns exec r$i sysctl -qw net.ipv4.ip_forward=1
  for c in all default ri ro; do ip netns exec r$i sysctl -qw net.ipv4.conf.$c.rp_filter=0; done
  ip -n r$i route add default via 10.200.$((i+1)).2
done
ip -n s route add default via 10.200.1.2
MAC=$(ip -n r1 -br link show ri | awk '{print $3}')
mkdir -p "$OUT/cap"
for f in "$OUT"/in/*.pcap; do
  v=$(basename "$f" .pcap); done_all=1
  for k in 1 2 3 4; do [ -s "$OUT/cap/$v.hop$k.pcap" ] || done_all=0; done
  [ $done_all = 1 ] && { echo "skip $v (done)"; continue; }
  pids=""
  for k in 1 2 3 4; do ip netns exec r$k tcpdump -i ro -U -Z root -w "$OUT/cap/$v.hop$k.tmp" "tcp and src net 175.45.176.0/24" >/dev/null 2>&1 & pids="$pids $!"; done
  sleep 2
  ip netns exec s python3 -I "$HERE/live_path.py" send "$f" e0 "$MAC" "$N"
  sleep 3; kill $pids; wait $pids 2>/dev/null || true
  for k in 1 2 3 4; do mv "$OUT/cap/$v.hop$k.tmp" "$OUT/cap/$v.hop$k.pcap"; done
  echo "captured $v"
done
for i in 1 2 3 4; do echo "r$i forwarded: $(ip -n r$i -s link show ro | awk 'NR==6{print $2}') packets out of ro"; done
python3 -I "$HERE/live_path.py" diff "$OUT" "$N"
echo LIVE_PATH_DONE
