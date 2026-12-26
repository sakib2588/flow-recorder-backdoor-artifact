# PC, two lanes from 2:40 PM 2026-12-22; lane A: Severi 100k sample; lane B: after the running Ma job, Severi stop 0.60, then Bachl and Ma on UNSW
P=results/recorded/confirm/r10; Q=$P/queue_pc.log; export MODELS=rf
run() { n=$1; shift; OUT=$P/$n.jsonl nice systemd-run --user --scope -q -p MemoryMax=4500M -p MemorySwapMax=1G .venv/bin/python -I novelty/recorded_r10/allatt.py "$@" 5521 3989 8191 > $P/$n.log 2>&1 && echo "$n DONE" >> $Q || echo "$n FAIL" >> $Q; }
cic() { export TABLE=results/recorded/cic_wide/cic_wide_nprobe.npz EDITS=c2 SPLIT=blocks5 PRESENT=1 DROP_FILE=results/recorded/confirm/reach_pruned_drop_cic.txt; }
( cic; export SEV_SAMPLE=100000; run severi_s100k severi ) &
( while [ -d /proc/$1 ]; do sleep 3; done; [ $(grep -c "done in" $P/bcr_cic.log) = 3 ] && echo "bcr_cic DONE" >> $Q || echo "bcr_cic FAIL" >> $Q
  cic; SEV_STOP=0.6 run severi_stop60 severi
  export TABLE=results/recorded/confirm/wide/edits_nprobe.npz EDITS=w1,c2 DROP_FILE=results/recorded/confirm/reach_pruned_drop.txt NDET=50; unset SPLIT PRESENT
  run bachl_unsw bachl; run bcr_unsw bcr ) &
wait; echo ALL_DONE >> $Q
