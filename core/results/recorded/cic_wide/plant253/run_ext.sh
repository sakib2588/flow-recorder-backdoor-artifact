P=results/recorded/cic_wide/plant253
r() { t=$1; tb=$2; s=$3; [ -f $P/${t}_s$s.done ] && return
  PLANT_MAXTTL=253:52 SPLIT=blocks5 .venv/bin/python -I novelty/recorded/edit_attack.py $P/$tb $P/${t}_s$s.jsonl $s rf > $P/${t}_s$s.log 2>&1 && { touch $P/${t}_s$s.done; echo ${t}_s${s}_DONE >> $P/queue_ext.log; } || echo ${t}_s${s}_FAIL >> $P/queue_ext.log; }
r h0 cic_ttl254_hop0_cic_wide_nprobe.npz 6143 & r h1 cic_wide_ttl254_hop1.npz 6143 & r h0 cic_ttl254_hop0_cic_wide_nprobe.npz 8837 & r h1 cic_wide_ttl254_hop1.npz 8837 & wait
echo ALL_DONE >> $P/queue_ext.log
