#!/bin/bash
set -u; J=$PWD; R=/data/novelty_h1h5/repo; O=/data/research/c4_pc/confirm_pair_2026-12-24; mkdir -p $O; export PYTHONDONTWRITEBYTECODE=1
while pgrep -f "[h]oy_record.py|[p]air.py /mnt|[s]everi_defense_big" >/dev/null || [ $(awk '/MemAvailable/{print int($2/1024)}' /proc/meminfo) -lt 4500 ]; do sleep 30; done   # one C4 training at a time
nice -n 5 $R/.venv/bin/python -I $J/pair_argus.py $R $O/argus.jsonl 3407 2711 4421 6029 7457 8663 > $O/argus.log 2>&1; echo "argus exit $?"; echo ALLDONE
