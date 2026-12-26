#!/usr/bin/env bash
set -e; P=/data/novelty_h1h5/.venv/bin/python; T=/data/novelty_h1h5/repo/results/recorded; export NT=4; O=${2:-out}; mkdir -p "$O"
for s in ${1:-5309 3407 9001}; do
  for c in unsw_goflows unsw_one_copy; do nice -n 15 $P -B lgbm_scores.py $T/$c.npz time "$O" $s; done
  for c in cic_goflows cic_nprobe; do nice -n 15 $P -B lgbm_scores.py $T/$c.npz blocks "$O" $s; done
done; echo ALL_DONE
