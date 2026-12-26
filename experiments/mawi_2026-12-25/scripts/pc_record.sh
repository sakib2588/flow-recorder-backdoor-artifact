#!/bin/bash
# on the PC: pc_record.sh SLICE   the four older recorders, all output in memory, only after the predictions are locked
set -u; R=/dev/shm/c4_mawi; cd $R && md5sum -c --quiet PRED.md5 || { echo "FAILED predictions not locked"; exit 1; }; export TMPDIR=$R/tmp; D=$R/bat/$1; X=/data/novelty_h1h5/repo/results/recorded; PY="nice /data/novelty_h1h5/.venv/bin/python -B"; cd $R/rec
for m in "goflows:$X/external/go-flows" nprobe: nfstream: "argus:$X/argus/bin"; do n=${m%%:*}; [ -s $D/$n.json ] || $PY battery.py $n "$D" ${m#*:} > "$D/$n.log" 2>&1; rc=$?; [ -s $D/$n.json ] || rc="$rc NO OUTPUT"; echo "$(date '+%-I:%M:%S %p') $1 $n exit $rc"; done; $PY nprobe_wide.py "$D" > "$D/wide.log" 2>&1; echo "$1 wide exit $?"
