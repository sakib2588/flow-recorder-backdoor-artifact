#!/bin/bash
# go-flows part of the rebuild on the laptop: copy the rows from the PC, compare checksums, build the table, train. Same scripts, arguments and seeds as job3/train.sh. usage: train_laptop.sh
set -u -o pipefail; H=experiments/rebuild_2026-12-23; W="core"; PY=(nice "$W/.venv/bin/python" -B); GT="$W/results/recorded/NUSW-NB15_GT.csv"
K=$H/out; O=$K/train; PC=user@remote-host; S=/data/research/c4_pc/rebuild_2026-12-23/goflows/rows; mkdir -p "$O" "$K/goflows"; date "+%I:%M:%S %p start"; [ -e "$O/goflows.jsonl" ] && { echo "goflows.jsonl exists, stop"; exit 1; }
[ -e "$K/goflows/rows" ] || scp -q -r -o BatchMode=yes -o ConnectTimeout=8 "$PC:$S" "$K/goflows/rows" || { echo FAILED copy; exit 1; }
ssh -o BatchMode=yes -o ConnectTimeout=8 $PC "cd $S && md5sum *" > "$K/goflows/rows.md5" && [ "$(wc -l < "$K/goflows/rows.md5")" = 80 ] && (cd "$K/goflows/rows" && md5sum -c --quiet ../rows.md5) || { echo FAILED checksum; exit 1; }
date "+%I:%M:%S %p 80 files equal to the PC"; cd "$H/job3/rec" || exit 1
[ -e "$K/goflows/unsw_goflows.npz" ] || "${PY[@]}" align_goflows.py "$K/goflows/rows" "$GT" "$H/job3/authors/CAIA_backdoor_15.csv.gz" "$K/goflows/unsw_goflows.npz" || { echo FAILED align; exit 1; }
date "+%I:%M:%S %p table built"; for s in 5309 3407 9001; do "${PY[@]}" one_attack.py "$K/goflows/unsw_goflows.npz" "$O/goflows.jsonl" $s rf lgbm || { echo "FAILED seed $s"; exit 1; }; date "+%I:%M:%S %p seed $s"; done; wc -l "$O/goflows.jsonl"; date "+%I:%M:%S %p DONE goflows"
