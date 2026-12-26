#!/usr/bin/env bash
mkdir -p out; nice -n 15 /data/novelty_h1h5/.venv/bin/python -B copies.py /mnt/Windows/datasets/UNSW-NB15/pcaps/17-2-2015/27.pcap out/unsw_27.json && echo ALL_DONE
