#!/bin/bash
# YAF records the eight captures after both prediction sets are frozen. Prints no counts.
set -u; L=~/research/papers/C4_attack-success/yaf_2026-12-25/large; cd $L && md5sum -c --quiet FROZEN_PRED.md5 || exit 1
one(){ [ -s $L/out/$1.json ] || nice -n 10 python3 -B $L/../scripts/record_yaf.py $L/bat/$1 $L/out/$1.json $L/work/$1 > $L/out/$1.log 2>&1; echo "$(date '+%-I:%M %p') $1 exit $?"; }
export -f one; export L; printf '%s\n' bruteforce-smb bruteforce-ssh dos-hulk dos-slowloris monday tuesday thursday friday | xargs -P 2 -I{} bash -c 'one {}'; echo ALLDONE
