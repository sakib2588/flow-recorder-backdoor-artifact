#!/bin/bash
# same three python files and the same calls as job/run.sh and job_argus/run.sh; only the wait for the Severi run is gone, the memory check stays
set -u; J=$PWD; R=/data/novelty_h1h5/repo; P="nice -n 5 $R/.venv/bin/python -I"; export PYTHONDONTWRITEBYTECODE=1; O=/data/research/c4_pc/confirm_pair_2026-12-24; NEW="2711 4421 6029 7457 8663"
free_ok(){ while [ $(awk '/MemAvailable/{print int($2/1024)}' /proc/meminfo) -lt $1 ]; do echo "$(date '+%-I:%M %p') waiting for $1 MB"; sleep 60; done; }
for t in "unsw_one_copy time" "cic_nprobe blocks" "unsw_goflows time" "cic_goflows blocks"; do set -- $t; free_ok 5500; $P $J/pair.py $R confirm $1 $2 $O/confirm_$1.jsonl 3407 $NEW > $O/confirm_$1.log 2>&1; echo "$1 exit $?"; done
[ -s $O/hoy_cic.npz ] && { free_ok 5500; $P $J/pair.py $R hoy $O/hoy_cic.npz $O/hoy.jsonl $NEW > $O/hoy.log 2>&1; echo "hoy exit $?"; }
free_ok 5500; $P $J/pair_argus.py $R $O/argus.jsonl 3407 $NEW > $O/argus.log 2>&1; echo "argus exit $?"; echo ALLDONE
