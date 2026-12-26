#!/bin/bash
# Same steps as record.sh, one part after another on the fast drive. Finished parts are copied to the big drive and checked. usage: record2.sh WORKERS
set -um; N=$1; R=/data/novelty_h1h5; PY="nice $R/.venv/bin/python -B"; T=$R/scratch/c4_rebuild_2026-12-23; K=/data/research/c4_pc/rebuild_2026-12-23; H=$(cd "$(dirname "$0")" && pwd)/rec
GF=$R/repo/results/recorded/external/go-flows; GT=$R/repo/results/recorded/NUSW-NB15_GT.csv; C=(/mnt/Windows/datasets/UNSW-NB15/pcaps/*/*.pcap)
[ ${#C[@]} = 80 ] || { echo "captures ${#C[@]}, stop"; exit 1; }; [ -e "$T" ] && { echo "$T exists, stop"; exit 1; }; cd "$H" || exit 1; md5sum *; md5sum "$GF" "$GT" "$(readlink -f $HOME/.local/bin/nprobe)"
free_mb() { df -Pm /data | awk 'NR==2{print $4}'; }
guarded() { "$@" & local p=$!; while kill -0 $p 2>/dev/null; do [ "$(free_mb)" -lt 2500 ] && { echo "FAILED disk under 2.5 GB, stopped"; kill -- -$p; }; sleep 5; done; wait $p; }
for P in goflows nprobe46 nprobe73; do
 O=$T/$P; [ -e "$K/$P" ] && { echo "$K/$P exists, stop"; exit 1; }; [ "$(free_mb)" -gt 8000 ] || { echo "FAILED only $(free_mb) MB free, stop"; exit 1; }; mkdir -p "$O"; date "+%I:%M:%S %p start $P"
 case $P in
  goflows)  guarded $PY goflows_tables.py $GF "$O/caia.json" "$O/rows" $N "${C[@]}" > "$O/record.log" 2>&1; ok=$?;;
  nprobe46) guarded $PY make_tables.py "$O/rows" $N "${C[@]}" > "$O/record.log" 2>&1; ok=$?; [ $ok = 0 ] && { $PY align.py "$O/rows" $GT "$O/unsw_one_copy.npz"; ok=$?; };;
  nprobe73) export NPROBE_ONLY=1 EDIT_VERSIONS=plain,w1,c2 NPROBE_COLUMNS="$(tr '\n' ' ' < nprobe_wide_fields.txt)"; guarded $PY edit_tables.py $GF "$O/caia.json" "$O/rows" $N "${C[@]}" > "$O/record.log" 2>&1; ok=$?; [ $ok = 0 ] && { $PY edit_build.py "$O/rows" $GT "$O"; ok=$?; };;
 esac
 echo "$P exit $ok, lines $(wc -l < "$O/record.log"), failed $(grep -ciE 'failed|error' "$O/record.log")"; tail -2 "$O/record.log" | cut -c1-300; [ $ok = 0 ] || exit 1
 mkdir -p "$K"; cp -r "$O" "$K/$P" && diff -rq "$O" "$K/$P" && rm -rf "${T:?}/$P" && date "+%I:%M:%S %p DONE $P, copy checked"
done; rmdir "$T"
