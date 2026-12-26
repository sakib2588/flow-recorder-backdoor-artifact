cd /data/novelty_h1h5/repo; P=results/recorded/confirm/r9_severi
until grep -q ALL_DONE results/recorded/confirm/r9_move/queue.log 2>/dev/null; do sleep 30; done
echo "start $(date +%s)" >> $P/queue.log
( TABLE=results/recorded/confirm/wide/edits_nprobe.npz EDITS=w1,c2 OUT=$P/severi_unsw.jsonl .venv/bin/python -I novelty/recorded/severi_defense.py 5521 3989 8191 > $P/severi_unsw.log 2>&1; echo "UNSW_EXIT $?" >> $P/queue.log ) &
( TABLE=results/recorded/cic_wide/cic_wide_nprobe.npz EDITS=c2 SPLIT=blocks5 PRESENT=1 OUT=$P/severi_cic.jsonl .venv/bin/python -I novelty/recorded/severi_defense.py 5521 3989 8191 > $P/severi_cic.log 2>&1; echo "CIC_EXIT $?" >> $P/queue.log ) &
wait; echo ALL_DONE >> $P/queue.log
