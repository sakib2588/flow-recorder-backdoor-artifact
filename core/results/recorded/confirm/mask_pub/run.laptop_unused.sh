cd "core"; C=results/recorded/confirm; L=$C/mask_pub
until grep -q ALL_DONE results/recorded/cic_wide/plant253/queue.log 2>/dev/null; do sleep 30; done
for m in mask_abbasi_drop mask_elshehaby_unsw; do
 TABLE=$C/wide/edits_nprobe.npz DROP_FILE=$C/$m.txt EDITS=w1,c2 MODELS=rf OUT=$L/$m.jsonl .venv/bin/python -I novelty/recorded/compare_defenses.py 5521 3989 8191 > $L/$m.log 2>&1 && echo ${m}_DONE >> $L/queue.log || echo ${m}_FAIL >> $L/queue.log
done; echo ALL_DONE >> $L/queue.log
