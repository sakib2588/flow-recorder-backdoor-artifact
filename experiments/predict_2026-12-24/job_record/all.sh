#!/bin/bash
# usage: all.sh PRED_MD5_FILE   records the 21 edits on the five slices, one after the other. Stops unless the frozen predictions are stored and unchanged.
set -u; O=/data/research/c4_pc/predict_2026-12-24; J=$(cd "$(dirname "$0")" && pwd)
cd $O/pred && md5sum -c "$J/$1" || { echo "FAILED predictions missing or changed"; exit 1; }
cd $O && md5sum -c data.md5 || { echo "FAILED slices changed"; exit 1; }
bad=0; for d in monday tuesday wednesday thursday friday; do bash "$J/run.sh" $O/bat $d 192.168.10. $O/data/$d.pcap || bad=1; done
grep -l FAILED $O/bat/*/*.log 2>/dev/null; [ $bad = 0 ] && echo "ALL_DONE" || { echo "FAILED one slice"; exit 1; }
