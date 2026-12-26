#!/bin/bash
# Group c3 of run_defenses.sh, same scripts, table, seeds and settings, with laptop paths.
set -u; J=$(pwd); R="core"; O=experiments/fill_2026-12-23/out/c3; mkdir -p "$O"; cd "$R" || exit 1; bad=0
export TABLE=results/recorded/confirm/dual_edits_goflows.npz EDITS=t1 MODELS=rf DROP_FILE="$J/lists/reach_drop_goflows_p1.txt"
for x in reach:compare_defenses bachl:bachl_prune severi:severi_defense; do
 OUT="$O/gf_t1_${x%%:*}.jsonl" nice -n 10 "$R/.venv/bin/python" -I "novelty/recorded/${x##*:}.py" 5521 3989 8191 > "$O/gf_t1_${x%%:*}.log" 2>&1; e=$?; echo "$(date '+%I:%M %p') ${x%%:*} exit $e"; [ $e = 0 ] || bad=1; done
[ $bad = 0 ] && echo "GROUP_DONE c3" || { echo "GROUP_FAILED c3"; exit 1; }
