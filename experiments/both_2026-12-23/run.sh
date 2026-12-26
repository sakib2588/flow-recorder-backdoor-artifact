#!/bin/bash
# usage: run.sh DATA SEED OUTNAME THREADS
set -e
export C4_ROOT="core"
cd experiments/both_2026-12-23
exec "$C4_ROOT/.venv/bin/python" -B both.py "$1" "$2" "out/$3.jsonl" "$4"
