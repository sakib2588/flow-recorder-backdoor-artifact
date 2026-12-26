#!/bin/bash
# usage: run.sh smoke | full WORKERS
set -u; R=/data/novelty_h1h5; PY="nice $R/.venv/bin/python -B"; T=/mnt/Windows/c4_doubled_tmp; K=/data/research/c4_pc/doubled_2026-12-23; H=$(cd "$(dirname "$0")" && pwd)/rec
GT=$R/repo/results/recorded/NUSW-NB15_GT.csv; C=(/mnt/Windows/datasets/UNSW-NB15/pcaps/*/*.pcap); [ ${#C[@]} = 80 ] || { echo "captures ${#C[@]}, stop"; exit 1; }
free_mb() { df -Pm /mnt/Windows | awk 'NR==2{print $4}'; }
[ "$(free_mb)" -gt 40000 ] || { echo "FAILED only $(free_mb) MB free"; exit 1; }; cd "$H" || exit 1
if [ $1 = smoke ]; then mkdir -p "$T/smoke" || exit 1; date "+%I:%M:%S %p start smoke"; $PY make_tables_doubled.py "$T/smoke" 1 "${C[0]}"; date "+%I:%M:%S %p end"; exit; fi
[ -e "$K/rows" ] && { echo "$K/rows exists, stop"; exit 1; }; mkdir -p "$T/rows" "$K" || exit 1; date "+%I:%M:%S %p start record"
setsid $PY make_tables_doubled.py "$T/rows" $2 "${C[@]}" > "$K/record.log" 2>&1 & p=$!
while kill -0 $p 2>/dev/null; do [ "$(free_mb)" -lt 10000 ] && { echo "FAILED disk under 10 GB, stopped"; kill -- -$p; exit 1; }; sleep 10; done; wait $p || exit 1
echo "lines $(wc -l < "$K/record.log") failed $(grep -c FAILED "$K/record.log")"; [ "$(grep -c FAILED "$K/record.log")" = 0 ] || exit 1
cp -r "$T/rows" "$K/rows" && diff -rq "$T/rows" "$K/rows" || exit 1; date "+%I:%M:%S %p align"; $PY align.py "$K/rows" $GT "$K/unsw_doubled.npz" || exit 1
for s in 5309 3407 9001; do date "+%I:%M:%S %p seed $s"; $PY one_attack.py "$K/unsw_doubled.npz" "$K/doubled.jsonl" $s rf lgbm || exit 1; done; date "+%I:%M:%S %p DONE doubled"
