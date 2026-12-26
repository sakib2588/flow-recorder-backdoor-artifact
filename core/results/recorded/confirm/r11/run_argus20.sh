#!/usr/bin/env bash
# R11 Test 1, 20-input table, on the laptop
D=results/recorded/confirm/r11; export ARGUS_W=$PWD/novelty/recorded RATES=0.01 N_JOBS=5; unset POISON PAD MAX_FEATURES DROP_COLS
scp -q user@remote-host:/data/novelty_h1h5/repo/results/recorded/argus/npz/edits_argus20.npz $D/argus/edits_argus20.npz || { echo "argus20 COPY FAILED" >> $D/train20.log; exit 1; }
want=$(.venv/bin/python -c "import json;print([v for k,v in json.load(open('$D/PREDICTIONS_R11.json'))['md5'].items() if k.endswith('argus20.npz')][0])"); [ "$want" = "$(md5sum < $D/argus/edits_argus20.npz | cut -c1-32)" ] || { echo "argus20 COPY FAILED, other hash" >> $D/train20.log; exit 1; }
echo "copy verified $want" >> $D/train20.log
for s in 5309 3407 9001; do nice -n 5 .venv/bin/python -B $D/code/edit_attack_pred.py $D/argus/edits_argus20.npz $D/argus/res_argus20.jsonl $s rf > $D/argus/res_argus20_$s.log 2>&1 && echo "argus20 s$s DONE $(date +'%-I:%M %p')" >> $D/train20.log || echo "argus20 s$s FAILED" >> $D/train20.log; done; echo "ALL_DONE argus20" >> $D/train20.log
