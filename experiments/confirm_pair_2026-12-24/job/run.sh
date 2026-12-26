#!/bin/bash
# starts inside the pushed folder; one step at a time, finished steps are skipped
set -u; J=$PWD; R=/data/novelty_h1h5/repo; P="nice -n 5 $R/.venv/bin/python -I"; export PYTHONDONTWRITEBYTECODE=1; O=/data/research/c4_pc/confirm_pair_2026-12-24; mkdir -p $O; W=/mnt/Windows/c4_tmp_2026-12-24; mkdir -p $W; NEW="2711 4421 6029 7457 8663"
free_ok(){ while [ $(awk '/MemAvailable/{print int($2/1024)}' /proc/meminfo) -lt $1 ]; do echo "$(date '+%-I:%M %p') waiting for $1 MB"; sleep 60; done; }
C=/mnt/Windows/datasets/CICIDS2017/official
( free_ok 5000; [ -s $O/hoy_cic.npz ] || $P $J/hoy_record.py $R $C $C/GeneratedLabelledFlows.zip $W $O > $O/record.log 2>&1; echo "record exit $?" )
while [ -e /proc/3904675 ]; do sleep 30; done                                       # the earlier C4 training job ends first
for t in "unsw_one_copy time" "cic_nprobe blocks" "unsw_goflows time" "cic_goflows blocks"; do set -- $t; free_ok 4500; $P $J/pair.py $R confirm $1 $2 $O/confirm_$1.jsonl 3407 $NEW > $O/confirm_$1.log 2>&1; echo "$1 exit $?"; done
[ -s $O/hoy_cic.npz ] && { free_ok 4500; $P $J/pair.py $R hoy $O/hoy_cic.npz $O/hoy.jsonl $NEW > $O/hoy.log 2>&1; echo "hoy exit $?"; }
echo ALLDONE
