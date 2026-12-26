# round 10 item 1, one job at a time; usage: run_gate.sh cic|unsw   (cwd = repo root)
C=results/recorded/confirm; P=$C/r10; PY="nice .venv/bin/python -I novelty/recorded/allatt.py"; Q=$P/queue_gate_$1.log
if [ "$1" = cic ]; then export TABLE=${CICT:-$C/cic_wide_nprobe.npz} EDITS=c2 SPLIT=blocks5 PRESENT=1; L=$C/reach_pruned_drop_cic.txt; else export TABLE=$C/wide/edits_nprobe.npz EDITS=w1,c2; L=$C/reach_pruned_drop.txt; fi
export MODELS=rf DROP_FILE=$L
run() { n=$1; shift; OUT=$P/$n.jsonl "$@" > $P/$n.log 2>&1 && echo "$n DONE" >> $Q || echo "$n FAIL" >> $Q; }
S="5521 3989 8191"
run cmp_$1 $=PY compare $=S
[ "$1" = cic ] && DROP_FILE=$C/reach_pruned_drop.txt run cmp22_$1 $=PY compare $=S
run bachl_$1 $=PY bachl $=S
run severi_$1 $=PY severi $=S
NDET=50 run bcr_$1 $=PY bcr $=S
if [ "$1" = cic ]; then SEV_SAMPLE=100000 run severi_s100k $=PY severi $=S; SEV_STOP=0.6 run severi_stop60 $=PY severi $=S; fi
echo ALL_DONE >> $Q
