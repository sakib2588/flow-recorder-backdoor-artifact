#!/bin/bash
# Compare everything rebuilt with everything stored. usage: verdict.sh REBUILT_DIR   (holds the three .npz files and train/*.jsonl)
W="core"; S="$W/results/recorded/confirm"; PY="$W/.venv/bin/python -B"; C=$(cd "$(dirname "$0")" && pwd); N=$1; P() { "$W/.venv/bin/python" -B "$@"; }
( P $C/compare_tables.py "$S/unsw_goflows.npz" "$N/unsw_goflows.npz" & P $C/compare_tables.py "$S/unsw_one_copy.npz" "$N/unsw_one_copy.npz" & P $C/compare_tables.py "$S/wide/edits_nprobe.npz" "$N/edits_nprobe.npz" & wait )
for m in rf lgbm; do X=5309,3407,9001; [ $m = rf ] && X=$X,6143,8837
 P $C/compare_numbers.py goflows p1 "$S/unsw_goflows_c1.jsonl" "$N/train/goflows.jsonl" $m 5309,3407,9001
 P $C/compare_numbers.py nprobe46 p1,p2 "$S/unsw_one_copy_c1.jsonl" "$N/train/nprobe46.jsonl" $m 5309,3407,9001
 P $C/compare_numbers.py nprobe73 w1,c2 "$S/c45_wide_all.jsonl,$S/fresh/c45_hop0.jsonl" "$N/train/nprobe73.jsonl" $m $X
 P $C/compare_numbers.py noflags c2 "$S/c5_wide_noflags.jsonl,$S/fresh/c5_wide_noflags.jsonl" "$N/train/noflags.jsonl" $m $X
done
