#!/usr/bin/env bash
# Dose-response: UNSW-NB15, 73-field nProbe table, rf, edits w1 and c2, draw 0, rates 0.1, 0.25, 0.5 percent of fit rows.
cd /data/novelty_h1h5/repo; O=results/recorded/confirm/dose
for r in 0.001 0.0025 0.005; do for s in 5309 3407 9001; do echo "$r $s"; done; done | \
  xargs -P 3 -L 1 sh -c "RATE=\$0 .venv/bin/python -I novelty/recorded/draw_spread.py results/recorded/confirm/wide/edits_nprobe.npz $O/dose_r\$0_s\$1.jsonl \$1 1 w1,c2 > $O/dose_r\$0_s\$1.log 2>&1"
echo "DOSE_DONE $(date +%r)" >> $O/queue.log
