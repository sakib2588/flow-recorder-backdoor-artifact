#!/usr/bin/env bash
# T2, one model at a time, resumable (finished files are skipped). Stops if less than 4 GB of memory is available.
F=experiments/falarm_2026-12-22
export C4_ROOT="core"; unset SMOKE OUTDIR TREES
for c in unsw_goflows unsw_nprobe73 unsw_nprobe73_pruned cic_goflows cic_nprobe73 cic_nprobe73_pruned unsw_nprobe46 cic_nprobe46 unsw_inputs8 unsw_inputs2 unsw_inputs16 unsw_inputs33; do for s in 5309 3407 9001; do
  while [ "$(awk '/MemAvailable/{print int($2/1048576)}' /proc/meminfo)" -lt 5 ]; do echo "waiting for memory"; sleep 30; done
  nice -n 19 "$C4_ROOT/.venv/bin/python" -B "$F/code/save_scores.py" $c $s >> "$F/out/t2.log" 2>&1 || { echo "FAILED $c $s"; tail -5 "$F/out/t2.log"; exit 1; }
done; done; echo ALL_DONE
