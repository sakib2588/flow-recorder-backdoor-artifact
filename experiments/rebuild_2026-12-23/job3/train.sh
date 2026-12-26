#!/bin/bash
# Build the go-flows table from the rebuilt rows, then train on the three rebuilt tables. usage: train.sh PART   (goflows, nprobe46, nprobe73, noflags)
set -u; P=$1; R=/data/novelty_h1h5; PY="nice $R/.venv/bin/python -B"; K=/data/research/c4_pc/rebuild_2026-12-23; O=$K/train; J=$(cd "$(dirname "$0")" && pwd); GT=$R/repo/results/recorded/NUSW-NB15_GT.csv
mkdir -p "$O"; cd "$J/rec" || exit 1; date "+%I:%M:%S %p start $P"; [ -e "$O/$P.jsonl" ] && { echo "$P.jsonl exists, stop"; exit 1; }
case $P in
 goflows)  [ -e "$K/goflows/unsw_goflows.npz" ] || $PY align_goflows.py "$K/goflows/rows" $GT "$J/authors/CAIA_backdoor_15.csv.gz" "$K/goflows/unsw_goflows.npz" || exit 1
           for s in 5309 3407 9001; do $PY one_attack.py "$K/goflows/unsw_goflows.npz" "$O/$P.jsonl" $s rf lgbm || exit 1; done;;
 nprobe46) for s in 5309 3407 9001; do $PY one_attack.py "$K/nprobe46/unsw_one_copy.npz" "$O/$P.jsonl" $s rf lgbm || exit 1; done;;
 nprobe73) for s in 5309 3407 9001; do $PY edit_attack.py "$K/nprobe73/edits_nprobe.npz" "$O/$P.jsonl" $s rf lgbm || exit 1; done; for s in 6143 8837; do $PY edit_attack.py "$K/nprobe73/edits_nprobe.npz" "$O/$P.jsonl" $s rf || exit 1; done;;
 noflags)  export DROP_COLS=TCP_FLAGS,CLIENT_TCP_FLAGS,SERVER_TCP_FLAGS; for s in 5309 3407 9001; do $PY edit_attack.py "$K/nprobe73/edits_nprobe.npz" "$O/$P.jsonl" $s rf lgbm || exit 1; done; for s in 6143 8837; do $PY edit_attack.py "$K/nprobe73/edits_nprobe.npz" "$O/$P.jsonl" $s rf || exit 1; done;;
esac
wc -l "$O/$P.jsonl"; date "+%I:%M:%S %p DONE $P"
