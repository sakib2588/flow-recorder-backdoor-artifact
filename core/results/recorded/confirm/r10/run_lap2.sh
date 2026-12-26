# takes severi_stop60 from the PC queue once the laptop 52-row runs are finished; the finished file is copied to the PC so its queue skips the seeds
C=results/recorded/confirm; P=$C/r10; Q=$P/queue_lap.log
until grep -q "cic200_h1_s9001" $Q; do sleep 10; done
SEV_STOP=0.6 TABLE=$C/cic_wide_nprobe.npz EDITS=c2 SPLIT=blocks5 PRESENT=1 MODELS=rf DROP_FILE=$C/reach_pruned_drop_cic.txt OUT=$P/severi_stop60.jsonl nice .venv/bin/python -I novelty/recorded/allatt.py severi 5521 3989 8191 > $P/severi_stop60.log 2>&1 && echo "severi_stop60 DONE" >> $Q || echo "severi_stop60 FAIL" >> $Q
scp -o BatchMode=yes -q $P/severi_stop60.jsonl user@remote-host:/data/novelty_h1h5/repo/$P/
