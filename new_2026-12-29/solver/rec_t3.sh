#!/bin/bash
# rec_t3.sh [SRCDIR] TAG... : record each SRCDIR/TAG.pcap on the PC nProbe. SRCDIR defaults to recbuild.
# Memory gate kept; fresh folder; cleanup.
set -e
SRCDIR=recbuild
case "$1" in recbuild|recbuild2) SRCDIR="$1"; shift;; esac
P=pop-os; O=(-o BatchMode=yes -o ConnectTimeout=8)
D=/dev/shm/c4_probe/t3_$(date +%H%M%S)
HERE="$(cd "$(dirname "$0")" && pwd)/$SRCDIR"
# refuse to start a second recorder
if command ssh "${O[@]}" $P 'pgrep -f "[n]prec_t3.py" >/dev/null'; then echo "RECORDER ALREADY RUNNING -- abort"; exit 1; fi
command ssh "${O[@]}" $P "mkdir -p $D"
for t in "$@"; do scp -q "${O[@]}" "$HERE/${t}.pcap" $P:$D/; done
scp -q "${O[@]}" "$(dirname "$0")/nprec_t3.py" $P:$D/
command ssh "${O[@]}" $P "A=\$(free -m | awk 'NR==2{print \$7}'); echo avail \$A; [ \$A -ge 8000 ] || { echo 'LOW MEMORY -- abort'; exit 1; }; cd $D && timeout 280 systemd-run --user --scope -q -p MemoryMax=4500M -p MemorySwapMax=0 python3 nprec_t3.py $D $* 2>&1 | tail -8"
for t in "$@"; do scp -q "${O[@]}" "$P:$D/np_${t}.json" "$HERE/"; done
command ssh "${O[@]}" $P "rm -rf $D"
echo "RECORDED: $*"
