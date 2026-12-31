#!/bin/bash
# record_n5.sh TAG PCAP : record PCAP with nProbe on the PC. Memory gate kept. Fresh folder.
set -e
TAG="$1"
PCAP="$2"
P=second machine
O=(-o BatchMode=yes -o ConnectTimeout=8)
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
REC="$ROOT/../known_2026-12-23/code/recorder.py"
if [ ! -f "$REC" ]; then
  REC="LOCAL_PATH"
fi
D=/dev/shm/c4_probe/n5_$(date +%H%M%S)
command ssh "${O[@]}" "$P" "mkdir -p $D"
scp -q "${O[@]}" "$PCAP" "$P:$D/${TAG}.pcap"
scp -q "${O[@]}" "$HERE/nprec_n5.py" "$REC" "$P:$D/"
command ssh "${O[@]}" "$P" "A=\$(awk '/MemAvailable/ {print int(\$2/1024)}' /proc/meminfo); echo avail \$A; [ \$A -ge 8000 ] || { echo 'LOW MEMORY -- abort'; exit 1; }; cd $D && timeout 280 systemd-run --user --scope -q -p MemoryMax=4500M -p MemorySwapMax=0 python3 nprec_n5.py $D $TAG 2>&1 | tail -8"
mkdir -p "$HERE/work"
scp -q "${O[@]}" "$P:$D/np_${TAG}.json" "$HERE/work/np_${TAG}.json"
command ssh "${O[@]}" "$P" "rm -rf $D"
echo "RECORDED: $TAG"
