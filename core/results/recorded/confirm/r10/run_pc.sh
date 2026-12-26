# PC, one job at a time under a memory cap; cwd = repo root
P=results/recorded/confirm/r10; Q=$P/queue_pc.log; export TABLE=results/recorded/cic_wide/cic_wide_nprobe.npz EDITS=c2 SPLIT=blocks5 PRESENT=1 MODELS=rf DROP_FILE=results/recorded/confirm/reach_pruned_drop_cic.txt
run() { n=$1; shift; OUT=$P/$n.jsonl nice systemd-run --user --scope -q -p MemoryMax=6500M -p MemorySwapMax=1G .venv/bin/python -I novelty/recorded_r10/allatt.py "$@" 5521 3989 8191 > $P/$n.log 2>&1 && echo "$n DONE" >> $Q || echo "$n FAIL" >> $Q; }
run severi_cic severi
run bachl_cic bachl
export NDET=50; run bcr_cic bcr
export SEV_SAMPLE=100000; run severi_s100k severi; unset SEV_SAMPLE
export SEV_STOP=0.6; run severi_stop60 severi
echo ALL_DONE >> $Q
