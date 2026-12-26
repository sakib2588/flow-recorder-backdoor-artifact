#!/usr/bin/env bash
cd "$(dirname "$0")"; powerprofilesctl set performance; for s in 5309 3407 9001; do echo $s; done | xargs -P 2 -I{} nice -n 5 "$C4_ROOT/.venv/bin/python" -B train.py models {} > out/train.log 2>&1; powerprofilesctl set balanced; echo "TRAIN DONE $(ls models/*.joblib | wc -l)" >> out/train.log
