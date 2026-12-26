#!/bin/bash
# One table of the dose test on the laptop. usage: run.sh unsw_goflows|cic_goflows|cic_nprobe     (1 percent cells of seed 5309 first, then the gate, then the new doses)
set -u; T=$1; D=experiments/dose_ttl_2026-12-23; W="core"; PY=(nice "$W/.venv/bin/python" -B); S="$W/results/recorded/confirm"; mkdir -p "$D/out"; cd "$D/code" || exit 1; date "+%I:%M:%S %p start $T"
case $T in unsw_goflows) SP=time; OLD=$S/unsw_goflows_c1.jsonl; K=p1;; cic_goflows) SP=blocks5; OLD=$S/r9_blk/pc/cic_goflows_c1.jsonl; K=p1;; cic_nprobe) SP=blocks5; OLD=$S/r9_blk/pc/cic_nprobe_c1.jsonl; K=p1,p2;; *) echo "FAILED unknown table"; exit 1;; esac
"${PY[@]}" dose.py "$S/$T.npz" $SP "$D/out/$T.repro.jsonl" 5309 p1 0.01 || { echo "FAILED training"; exit 1; }
"${PY[@]}" judge_dose.py repro "$D/out/$T.repro.jsonl" "$OLD" || { echo "FAILED gate, 1 percent not reproduced"; exit 1; }
"${PY[@]}" dose.py "$S/$T.npz" $SP "$D/out/$T.jsonl" 5309,3407,9001 $K 0.005,0.0025,0.001 || { echo "FAILED training"; exit 1; }
wc -l "$D/out/$T.jsonl"; date "+%I:%M:%S %p DONE $T"
