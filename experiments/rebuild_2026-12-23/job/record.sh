#!/bin/bash
# Record all 80 UNSW-NB15 captures again into an empty folder and build the table. usage: record.sh PART WORKERS   (PART = goflows, nprobe46, nprobe73)
set -u; P=$1; N=$2; R=/data/novelty_h1h5; PY="nice $R/.venv/bin/python -B"; O=/data/research/c4_pc/rebuild_2026-12-23/$P; H=$(cd "$(dirname "$0")" && pwd)/rec
GF=$R/repo/results/recorded/external/go-flows; GT=$R/repo/results/recorded/NUSW-NB15_GT.csv; C=(/mnt/Windows/datasets/UNSW-NB15/pcaps/*/*.pcap)
[ -e "$O" ] && { echo "folder exists, stop"; exit 1; }; [ ${#C[@]} = 80 ] || { echo "captures ${#C[@]}, stop"; exit 1; }; mkdir -p "$O"; cd "$H" || exit 1; md5sum *; md5sum "$GF" "$GT" $(readlink -f $HOME/.local/bin/nprobe); date "+%I:%M:%S %p start $P"
case $P in
 goflows)  $PY goflows_tables.py $GF "$O/caia.json" "$O/rows" $N "${C[@]}" | tee "$O/record.log";;
 nprobe46) $PY make_tables.py "$O/rows" $N "${C[@]}" | tee "$O/record.log"; $PY align.py "$O/rows" $GT "$O/unsw_one_copy.npz";;
 nprobe73) export NPROBE_ONLY=1 EDIT_VERSIONS=plain,w1,c2 NPROBE_COLUMNS="$(tr '\n' ' ' < nprobe_wide_fields.txt)"; $PY edit_tables.py $GF "$O/caia.json" "$O/rows" $N "${C[@]}" | tee "$O/record.log"; $PY edit_build.py "$O/rows" $GT "$O";;
esac
grep -c FAILED "$O/record.log"; date "+%I:%M:%S %p DONE $P"; ls -la "$O"
