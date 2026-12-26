#!/usr/bin/env bash
# R11 Test 2 (PREREG_R11): nProbe 67 inputs, edits t2 and w2; arm F max_features, arm P padding; base = as published
D=results/recorded/confirm/r11; export POISON=t2,w2 N_JOBS=6 ARGUS_W=$PWD/novelty/recorded
for s in 5309 3407 9001; do for a in base pad67 f2 f16 f33; do
  unset PAD MAX_FEATURES; case $a in pad67) export PAD=67;; f*) export MAX_FEATURES=${a#f};; esac
  nice -n 5 .venv/bin/python -B $D/code/edit_attack_pred.py $D/t2w2/edits_nprobe.npz $D/cause_$a.jsonl $s rf > $D/cause_${a}_$s.log 2>&1 && echo "$a s$s DONE $(date +'%-I:%M %p')" >> $D/cause.log || echo "$a s$s FAILED" >> $D/cause.log
done; done; echo ALL_DONE >> $D/cause.log
