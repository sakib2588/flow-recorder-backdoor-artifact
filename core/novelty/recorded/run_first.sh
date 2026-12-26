#!/bin/bash
# Wait for the recordings, join them on the laptop, then train trees here and the neural network on the desktop. Seed 42, exploratory.
set -e; cd "$(dirname "$0")/../.."; H=user@remote-host; R=/data/novelty_h1h5/repo; D=results/recorded; S="ssh -o BatchMode=yes -o ConnectTimeout=15 -o ServerAliveInterval=15 $H"
$S "cd $R; for v in plain p1 p2; do ls $D/one_copy/\$v/*.npz | grep -vc part; done"
scp -q -r -o BatchMode=yes $H:$R/$D/one_copy $D/
.venv/bin/python novelty/recorded/align.py $D/one_copy $D/NUSW-NB15_GT.csv $D/unsw_one_copy.npz
scp -q -o BatchMode=yes $D/unsw_one_copy.npz $H:$R/$D/; scp -q -o BatchMode=yes novelty/recorded/*.py $H:$R/novelty/recorded/
date '+trees start %I:%M:%S %p'
$S "cd $R; .venv/bin/python novelty/recorded/one_attack.py $D/unsw_one_copy.npz $D/first_mlp.jsonl 42 mlp 2>&1" > $D/first_mlp.txt &
.venv/bin/python novelty/recorded/one_attack.py $D/unsw_one_copy.npz $D/first_trees.jsonl 42 lgbm rf > $D/first_trees.txt 2>&1 || true
wait; scp -q -o BatchMode=yes $H:$R/$D/first_mlp.jsonl $D/ || true; cat $D/first_trees.txt $D/first_mlp.txt; date '+finished %I:%M:%S %p'
