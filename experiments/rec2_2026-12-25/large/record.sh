#!/bin/bash
# usage: record.sh nfpcapd|tstat   records the eight captures after the freeze. Prints no counts of edits.
set -u; R=~/research/papers/C4_attack-success/rec2_2026-12-25; L=$R/large; cd $L && md5sum -c --quiet FROZEN_LARGE.md5 && [ $(ls pred/*.json | wc -l) = 16 ] || exit 1
for n in bruteforce-smb bruteforce-ssh dos-hulk dos-slowloris monday tuesday thursday friday; do [ -s out/$n.$1.json ] || python3 -B $R/scripts/record.py $1 bat/$n out/$n.$1.json work/$n.$1 > out/$n.$1.log 2>&1; echo "$(date '+%-I:%M %p') $n $1 exit $? $(tail -1 out/$n.$1.log | cut -c1-200)"; done; echo ALLDONE
