#!/usr/bin/env bash
# step 1: capture 9 alone, checked by hand, then 1 to 8 with 2 workers. usage: run_twins.sh first|rest
cd "$(dirname "$0")"; R=/data/novelty_h1h5/repo; O=/data/research/c4_pc/twins/out; mkdir -p $O; export B_W=$R/novelty/recorded NPROBE_COLUMNS="$(cat widecols.txt)"
case "$1" in first) L=9;; rest) L="1 2 3 4 5 6 7 8";; *) exit 2;; esac
for pass in 1 2; do for i in $L; do echo /mnt/Windows/datasets/UNSW-NB15/pcaps/22-1-2015/$i.pcap; done | xargs -P 2 -I{} nice -n 5 $R/.venv/bin/python -B twin_tables.py $R/results/recorded/external/go-flows $R/results/recorded/edits_wide/caia.json $O {} >> $O/tables.log 2>&1; done
echo "STEP1 $1 DONE $(ls $O/sc2/*.npz | wc -l) $(date +'%-I:%M %p')" >> $O/tables.log
