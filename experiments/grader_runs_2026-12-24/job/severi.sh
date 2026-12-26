#!/bin/bash
# part C
set -u; J=$(pwd); R=/data/novelty_h1h5/repo; O=/data/research/c4_pc/grader_2026-12-24/C; mkdir -p $O; cd $R || exit 1; cp $J/severi_defense_big.py novelty/recorded/severi_defense_big.py
TABLE=results/recorded/cic_wide/cic_wide_nprobe.npz EDITS=c2 MODELS=rf SPLIT=blocks5 PRESENT=1 OUT=$O/severi_big_cic.jsonl nice -n 10 .venv/bin/python -I novelty/recorded/severi_defense_big.py 5521 3989 8191 > $O/severi_big_cic.log 2>&1; e=$?; echo "$(date '+%I:%M %p') severi exit $e"; exit $e
