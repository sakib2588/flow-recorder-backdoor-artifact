P=results/recorded/confirm/r10; Q=$P/queue_srv.log; export NO_ALL=1 MOVE_HIST=1 MOVE_FIT_MAXTTL=253:200
PY=$(ls -d ~/novelty_run/.venv/bin/python ~/novelty_venv/bin/python ~/venv/bin/python 2>/dev/null | head -1); [ -n "$PYBIN" ] && PY=$PYBIN
for h in 0 1; do T=results/recorded/confirm/wide/edits_nprobe.npz; [ $h = 1 ] && T=results/recorded/confirm/wide_hop1/edits_nprobe.npz
 for s in 5309 3407 9001 6143 8837; do nice $PY -I novelty/recorded_r10/edit_attack_hist.py $T $P/unsw_h$h.jsonl $s rf > $P/unsw_h${h}_s$s.log 2>&1 && echo "unsw_h${h}_s$s DONE" >> $Q || echo "unsw_h${h}_s$s FAIL" >> $Q; done; done; echo ALL_DONE >> $Q
