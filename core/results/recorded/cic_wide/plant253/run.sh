cd "$1"; P=results/recorded/cic_wide/plant253
job() { t=$1; s=$2; PLANT_MAXTTL=253:52 SPLIT=blocks5 .venv/bin/python -I novelty/recorded/edit_attack.py $P/$3 $P/${t}_s$s.jsonl $s rf > $P/${t}_s$s.log 2>&1 && echo ${t}_s${s}_DONE >> $P/queue.log || echo ${t}_s${s}_FAIL >> $P/queue.log; }
for s in 5309 3407 9001; do job h0 $s cic_ttl254_hop0_cic_wide_nprobe.npz & done; wait
for s in 5309 3407 9001; do job h1 $s cic_wide_ttl254_hop1.npz & done; wait
echo ALL_DONE >> $P/queue.log
