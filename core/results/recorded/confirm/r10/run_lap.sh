# laptop queues after the split across three machines; $1 = pid of the running compare job, $2 = pid of the running control job
C=results/recorded/confirm; P=$C/r10; Q=$P/queue_lap.log; A=results/recorded/cic_wide/plant253; PY="nice .venv/bin/python -I"
( while [ -d /proc/$1 ]; do sleep 5; done; [ $(grep -c '"seed": 8191.*"kind": "reach"' $P/cmp_cic.jsonl) = 2 ] && echo "cmp_cic DONE" >> $Q || echo "cmp_cic FAIL" >> $Q
  export MODELS=rf; TABLE=$C/cic_wide_nprobe.npz EDITS=c2 SPLIT=blocks5 PRESENT=1 DROP_FILE=$C/reach_pruned_drop.txt OUT=$P/cmp22_cic.jsonl $=PY novelty/recorded/allatt.py compare 5521 3989 8191 > $P/cmp22_cic.log 2>&1 && echo "cmp22_cic DONE" >> $Q || echo "cmp22_cic FAIL" >> $Q
  export TABLE=$C/wide/edits_nprobe.npz EDITS=w1,c2 DROP_FILE=$C/reach_pruned_drop.txt NDET=50
  for k in compare severi bachl bcr; do OUT=$P/${k}_unsw.jsonl $=PY novelty/recorded/allatt.py $k 5521 3989 8191 > $P/${k}_unsw.log 2>&1 && echo "${k}_unsw DONE" >> $Q || echo "${k}_unsw FAIL" >> $Q; done ) &
( while [ -d /proc/$2 ]; do sleep 5; done; [ $(grep -c "done in" $P/repair_ctl.log) = 3 ] && echo "ctl DONE" >> $Q || echo "ctl FAIL" >> $Q
  for v in 253 200; do for h in 0 1; do T=$A/cic_ttl254_hop0_cic_wide_nprobe.npz; [ $h = 1 ] && T=$A/cic_wide_ttl254_hop1.npz
  for s in 5309 3407 9001; do NO_ALL=1 MOVE_HIST=1 PLANT_MAXTTL=$v:52 SPLIT=blocks5 $=PY novelty/recorded/edit_attack_hist.py $T $P/cic${v}_h$h.jsonl $s rf > $P/cic${v}_h${h}_s$s.log 2>&1 && echo "cic${v}_h${h}_s$s DONE" >> $Q || echo "cic${v}_h${h}_s$s FAIL" >> $Q; done; done; done ) &
wait; echo ALL_DONE >> $Q
