#!/usr/bin/env bash
P=/data/novelty_h1h5/.venv/bin/python; D=/mnt/Windows/datasets/CICIDS2017/official; mkdir -p out
printf '%s\n' Tuesday-WorkingHours Wednesday-workingHours Thursday-WorkingHours Friday-WorkingHours | nice -n 15 xargs -P 2 -I{} $P -B copies.py $D/{}.pcap out/{}.json && echo ALL_DONE
