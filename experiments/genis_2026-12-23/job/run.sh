#!/bin/bash
# usage: run.sh OUT NAME ATTACKER BASE.pcap     recording only, no training
set -u; O=$1; N=$2; A=$3; B=$4; R=/data/novelty_h1h5; PY="nice $R/.venv/bin/python -B"; X=$R/repo/results/recorded; D=$O/$N; H=$(cd "$(dirname "$0")" && pwd)/rec
mkdir -p "$O"; [ -e "$D" ] && { echo "folder exists, stop"; exit 1; }; cd "$H" || exit 1; md5sum *.py
$PY battery.py make "$B" "$D" "$A" || { echo FAILED make; exit 1; }
for m in "goflows:$X/external/go-flows" nprobe: nfstream: "argus:$X/argus/bin"; do n=${m%%:*}; date "+%I:%M:%S %p $n"; $PY battery.py $n "$D" ${m#*:} > "$D/$n.log" 2>&1 || echo "FAILED $n"; done
date "+%I:%M:%S %p wide"; $PY nprobe_wide.py "$D" > "$D/wide.log" 2>&1 || echo "FAILED wide"
ls "$D"/*.json | wc -l; date "+%I:%M:%S %p DONE $N"
