cd "core"; C=results/recorded/confirm; P=$C/mlp_cell
until grep -q ALL_DONE results/recorded/cic_wide/plant253/queue.log 2>/dev/null; do sleep 30; done
FINEPRUNE=1 TABLE=$C/cic_goflows_e.npz DROP_FILE=$C/reach_drop_goflows_p1.txt EDITS=p1 MODELS=mlp OUT=$P/mlp_cell.jsonl .venv/bin/python -I novelty/recorded/compare_defenses.py 5521 3989 8191 > $P/mlp_cell.log 2>&1 && echo MLP_DONE >> $P/queue.log || echo MLP_FAIL >> $P/queue.log
