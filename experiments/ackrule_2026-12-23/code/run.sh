#!/usr/bin/env bash
# usage: run.sh edits | run.sh unsw | run.sh cic
set -e; cd "$(dirname "$0")"; R=/data/novelty_h1h5/repo; O=/data/research/c4_pc/ackrule/out; export SCRATCH=/data/c4_scratch B_W=$R/novelty/recorded; export NPROBE_COLUMNS="$(cat /data/research/c4_pc/twins/code/widecols.txt)"; mkdir -p $O $SCRATCH
[ "$(df --output=avail -B1 /data | tail -1)" -gt 7000000000 ] || { echo "under 7 GB free"; exit 1; }
P="$R/.venv/bin/python -B ackrule.py"; B=$R/results/recorded/battery/plain.pcap
case $1 in edits) $P edits $B $O;; unsw) $P natural $B $O unsw;; cic) S=$SCRATCH/ack_cic_slice.pcap; $R/.venv/bin/python -B cut.py /mnt/Windows/datasets/CICIDS2017/Monday-WorkingHours.pcap $S 1500000; $P natural $S $O cic; rm -f $S;; esac
