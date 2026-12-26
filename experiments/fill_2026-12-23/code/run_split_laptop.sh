#!/bin/bash
# Part D on the laptop, same frozen ttl_split.py, pinned to 5 cores
C=experiments/doubled_2026-12-23/out
exec nice -n 10 taskset -c 0-4 "core/.venv/bin/python" -B ttl_split.py $C/unsw_doubled.npz $C/doubled.jsonl split.json
