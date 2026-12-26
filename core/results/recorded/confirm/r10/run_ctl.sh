# round 10 item 3a, perceptron positive control on the laptop GPU, then item 2 (52-row controls), two jobs at a time never more
C=results/recorded/confirm; P=$C/r10; Q=$P/queue_ctl.log; A=results/recorded/cic_wide/plant253; PY="nice .venv/bin/python -I"
CTL_NEW=1 SPLIT=blocks5 TABLE=$C/cic_goflows_e.npz EDITS=p1 OUT=$P/repair_ctl.jsonl $=PY novelty/recorded/mlp_repair_ctl.py 5521 3989 8191 > $P/repair_ctl.log 2>&1 && echo ctl DONE >> $Q || echo ctl FAIL >> $Q
j() { n=$1; shift; NO_ALL=1 MOVE_HIST=1 env "$@" > $P/$n.log 2>&1 && echo "$n DONE" >> $Q || echo "$n FAIL" >> $Q; }
E="novelty/recorded/edit_attack_hist.py"
for h in 0 1; do T=$C/wide/edits_nprobe.npz; [ $h = 1 ] && T=$C/wide_hop1/edits_nprobe.npz
 for s in 5309 3407 9001 6143 8837; do j unsw_h${h}_s$s MOVE_FIT_MAXTTL=253:200 $=PY $E $T $P/unsw_h$h.jsonl $s rf; done; done
for v in 253 200; do for h in 0 1; do T=$A/cic_ttl254_hop0_cic_wide_nprobe.npz; [ $h = 1 ] && T=$A/cic_wide_ttl254_hop1.npz
 for s in 5309 3407 9001; do j cic${v}_h${h}_s$s PLANT_MAXTTL=$v:52 SPLIT=blocks5 $=PY $E $T $P/cic${v}_h$h.jsonl $s rf; done; done; done
echo ALL_DONE >> $Q
