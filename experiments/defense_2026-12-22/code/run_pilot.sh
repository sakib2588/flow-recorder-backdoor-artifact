#!/usr/bin/env bash
# usage: run_pilot.sh SEED   (one seed at a time, resumable)
D=experiments/defense_2026-12-22
export C4_ROOT="core"
C="$C4_ROOT/results/recorded/confirm"
export TABLE="$C/cic_wide_nprobe.npz" DROP_FILE="$C/reach_pruned_drop_cic.txt" EDITS=c2 SPLIT=blocks5 PRESENT=1 MODELS=rf OUT=$D/out/pilot.jsonl; unset SMOKE
nice "$C4_ROOT/.venv/bin/python" -B "$D/code/blind_check.py" "$1" > "$D/out/pilot_$1.log" 2>&1; echo "seed $1 exit $?"; tail -2 "$D/out/pilot_$1.log"
