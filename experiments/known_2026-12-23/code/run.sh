#!/bin/bash
# Record the made-up capture twice with four recorders on the PC, then judge. usage: run.sh OUT   (recording only, no model)
set -u; O=$1; R=/data/novelty_h1h5; PY="nice $R/.venv/bin/python -B"; X=$R/repo/results/recorded; cd "$(dirname "$0")" || exit 1
[ -e "$O" ] && { echo "FAILED folder exists"; exit 1; }; mkdir -p "$O"; md5sum *.py nprobe_wide_fields.txt; $PY make.py "$O/known.pcap" "$O/truth.json" || { echo FAILED make; exit 1; }
for i in 1 2; do for m in nprobe46: nprobe73: "goflows:$X/external/go-flows" "argus:$X/argus/bin"; do n=${m%%:*}; $PY record.py $n "$O/known.pcap" "$O/$n.$i.jsonl" ${m#*:} || { echo "FAILED $n $i"; exit 1; }; done; done
$PY judge.py "$O/truth.json" "$O" > "$O/VERDICT_KNOWN.txt" || { echo FAILED judge; exit 1; }; date "+%I:%M:%S %p DONE known"
