#!/bin/bash
# usage: run.sh   leaf pruning with leaf use counted on benign validation flows only, CIC-IDS-2017, CWR edit, three stored seeds
set -u; J=$(pwd); R=/data/novelty_h1h5/repo; O=/data/research/c4_pc/zerouse_2026-12-24; mkdir -p $O; md5sum $J/bachl_prune_benign.py; cd $R || exit 1
export RECORDED=$R/novelty/recorded TABLE=results/recorded/cic_wide/cic_wide_nprobe.npz EDITS=c2 MODELS=rf SPLIT=blocks5 PRESENT=1 OUT=$O/cic_c2_benign_use.jsonl
nice -n 10 $R/.venv/bin/python -B $J/bachl_prune_benign.py 5521 3989 8191; e=$?; [ $e = 0 ] && echo DONE || { echo FAILED; exit 1; }
