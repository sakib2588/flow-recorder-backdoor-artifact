cd /data/novelty_h1h5/repo; O=results/recorded/confirm/r9_blk; T=results/recorded; PY='.venv/bin/python -I'; N=novelty/recorded
q() { n=$1; shift; "$@" > $O/$n.log 2>&1 && echo ${n}_DONE >> $O/queue.log || echo ${n}_FAIL >> $O/queue.log; }
cpu() { for s in 5309 3407 9001; do for t in goflows nprobe; do q c1_${t}_$s $PY $N/one_attack_blk.py $T/cic_$t.npz $O/cic_${t}_c1.jsonl $s rf lgbm; done; done; }
hops() { export OMP_NUM_THREADS=4; for s in 5309 3407 9001 6143 8837; do q hop_B_$s $PY $N/l1_hops_blk.py score $T/cic_goflows.npz $O/B_s$s.jsonl $s hop
  PLANT_BENIGN_FWDMAX=59:2:9999999,58:2:9999999 q hop_S_$s $PY $N/l1_hops_blk.py score $T/cic_goflows.npz $O/S_s$s.jsonl $s hop
  DROP_BENIGN_FWDMAX=54,55,56,57,58,59,60 HOPS_MAX=10 q hop_W_$s $PY $N/l1_hops_blk.py score $T/cic_goflows.npz $O/W_s$s.jsonl $s hop; done; }
gpu() { SPLIT=blocks5 TABLE=$O/../r9_repair/cic_goflows_e.npz EDITS=p1 OUT=$O/repair.jsonl q repair $PY $N/mlp_repair.py 5521 3989 8191
  for s in 5309 3407 9001; do for t in goflows nprobe; do q c1mlp_${t}_$s $PY $N/one_attack_blk.py $T/cic_$t.npz $O/cic_${t}_mlp_c1.jsonl $s mlp-spread; done; done; }
cpu & hops & gpu & wait; echo ALL_DONE >> $O/queue.log
