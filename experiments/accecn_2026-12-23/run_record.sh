#!/usr/bin/env bash
# usage: run_record.sh first|rest   (first = one capture)
cd "$(dirname "$0")"; R=/data/novelty_h1h5/repo; O=/data/research/c4_pc/accecn/out; export SCRATCH=/data/c4_scratch; mkdir -p $O $SCRATCH; export B_W=$R/novelty/recorded NPROBE_COLUMNS="$(cat ../../twins/code/widecols.txt)"
L=$(ls /mnt/Windows/datasets/UNSW-NB15/pcaps/17-2-2015/*.pcap | sort -V | head -27); [ "$1" = first ] && L=$(echo "$L" | head -1)
echo "$L" | xargs -P 1 -I{} nice -n 5 $R/.venv/bin/python -B record_arms.py $O {} >> $O/rec.log 2>&1
echo "ACCECN $1 DONE $(ls $O/new1/*.npz | wc -l) $(date +'%-I:%M %p')" >> $O/rec.log
