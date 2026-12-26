#!/bin/bash
# predictions only, no recorder runs here
set -u; J=$(cd "$(dirname "$0")" && pwd); O=/data/research/c4_pc/predict_2026-12-24
[ -e $O/pred ] && { echo "FAILED pred exists"; exit 1; }; [ -e $O/bat ] && { echo "FAILED a recording folder exists already"; exit 1; }
cd $O && md5sum -c data.md5 || exit 1; md5sum $J/predict.py $J/rec/pcapedit.py; mkdir $O/pred
pids=(); for d in monday tuesday wednesday thursday friday; do nice python3 -I -B $J/predict.py $O/data/$d.pcap 192.168.10. $O/pred/$d.json $J/rec > $O/pred/$d.log 2>&1 & pids+=($!); done
bad=0; for p in ${pids[@]}; do wait $p || bad=1; done; [ $bad = 0 ] || { echo FAILED; tail -3 $O/pred/*.log; exit 1; }
cd $O/pred && md5sum *.json | tee pred.md5; date '+%b %-d %-I:%M:%S %p'; echo DONE
