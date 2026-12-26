#!/usr/bin/env bash
# R12: after the 53 training-day recordings, build the pool and train three seeds. Resumable; finished rows are skipped.
cd /data/novelty_h1h5/repo; O=results/recorded/study_b; L=$O/train.log; T=results/recorded/confirm/wide/edits_nprobe.npz; C=novelty/recorded_r12
until grep -q TABLES_DONE $O/tables.log 2>/dev/null; do sleep 10; done
for v in c2 h hc2; do [ "$(ls $O/$v/*.npz | wc -l)" = 53 ] || { echo "FAILED: $v does not hold 53 recordings" >> $L; exit 1; }; done
[ -f $O/pool.npz ] || EXPECT=53 .venv/bin/python -B $C/benign_build.py $T results/recorded/edits_wide/plain $O $O/pool_tmp.npz > $O/build.log 2>&1 && { [ -f $O/pool.npz ] || mv $O/pool_tmp.npz $O/pool.npz; } || { echo "FAILED build" >> $L; exit 1; }
for s in 5309 3407 9001; do N_JOBS=5 nice -n 5 .venv/bin/python -B $C/benign_attack.py $T $O/pool.npz $O/res_b.jsonl $s >> $O/train_detail.log 2>&1 || { echo "FAILED seed $s" >> $L; exit 1; }; echo "seed $s DONE $(date +'%-I:%M %p')" >> $L; done
echo "ALL_DONE study_b" >> $L
