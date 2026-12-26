#!/usr/bin/env bash
# usage: run_why.sh SEED   exploratory diagnosis, same environment as run_pilot.sh, one line per model in out/why_cut.jsonl
D=experiments/defense_2026-12-22
export C4_ROOT="core"
C="$C4_ROOT/results/recorded/confirm"
export TABLE="$C/cic_wide_nprobe.npz" DROP_FILE="$C/reach_pruned_drop_cic.txt" EDITS=c2 SPLIT=blocks5 PRESENT=1 MODELS=rf OUT=$D/out/why_cut.jsonl; unset SMOKE
nice "$C4_ROOT/.venv/bin/python" -B "$D/code/why_cut.py" "$1" > "$D/out/why_$1.log" 2>&1; echo "seed $1 exit $?"; tail -9 "$D/out/why_$1.log"
