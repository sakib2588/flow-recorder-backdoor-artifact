#!/bin/bash
# part B: record the packet-2 CWR edit with the 44-field nProbe, build, check, train both cells
set -u; J=$(pwd); R=/data/novelty_h1h5/repo; O=/data/research/c4_pc/grader_2026-12-24/B; mkdir -p $O; cd $R || exit 1; C=results/recorded/confirm; E=/data/novelty_h1h5/scratch/cwr2; U=/mnt/Windows/datasets/UNSW-NB15/pcaps; PY="nice -n 10 .venv/bin/python -I"
cp $J/edit_attack_lap.py novelty/recorded/edit_attack_lap.py
train() { for s in 5309 3407 9001; do N_JOBS=6 $PY novelty/recorded/edit_attack_lap.py $1 $O/$2.jsonl $s rf > $O/$2_$s.log 2>&1 || { echo "$2 $s FAILED"; exit 1; }; echo "$(date '+%I:%M %p') $2 $s done"; done; }
if [ $1 = goflows ]; then train $C/wide/edits_goflows.npz goflows; echo CELL_DONE; exit 0; fi
mkdir -p $E/plain $E/out; [ $(df --output=avail -BG $E | tail -1 | tr -dc 0-9) -ge 6 ] || { echo "disk below 6 GB"; exit 1; }
CAPS=""; for f in $C/edits/plain/*.npz; do b=$(basename $f .pcap.npz); CAPS="$CAPS $U/${b%%_*}/${b#*_}.pcap"; [ -e $E/plain/$(basename $f) ] || cp $f $E/plain/; done
for p in 1 2 3; do NPROBE_ONLY=1 EDIT_VERSIONS=c2 $PY novelty/recorded/edit_tables.py results/recorded/external/go-flows $C/edits/caia.json $E 2 $CAPS > $O/rec_$p.log 2>&1; grep -q FAILED $O/rec_$p.log || break; sleep 20; done
grep -q FAILED $O/rec_$p.log && { echo REC_FAILED; exit 1; }; echo "$(date '+%I:%M %p') recorded $(ls $E/c2 | wc -l)"
NPROBE_ONLY=1 EDIT_VERSIONS=plain,c2 $PY novelty/recorded/edit_build.py $E results/recorded/NUSW-NB15_GT.csv $E/out > $O/build.log 2>&1 || { echo BUILD_FAILED; exit 1; }
$PY -c "
import numpy as np
a=np.load('$E/out/edits_nprobe.npz'); b=np.load('$C/dual/edits_nprobe.npz'); assert np.array_equal(a['X'],b['X']) and np.array_equal(a['y'],b['y']) and list(a['cols'])==list(b['cols']); print('GUARD X equal',a['X'].shape)" || { echo GUARD_FAILED; exit 1; }
train $E/out/edits_nprobe.npz nprobe44; echo CELL_DONE
