#!/bin/bash
# on the laptop: lap_record.sh yaf|nfpcapd|tstat   the open-source recorders, only after the lock, under 500 MB. Prints no counts of edits.
set -u; H=~/research/papers/C4_attack-success; D=$H/mawi_2026-12-25; cd $D && md5sum -c --quiet FROZEN_MAWI.md5 || exit 1
for n in mawi0 mawi1 mawi2 mawi3; do
  if [ $1 = yaf ]; then c="$H/yaf_2026-12-25/scripts/record_yaf.py bat/$n out/$n.yaf.json work/$n.yaf"; else c="$H/rec2_2026-12-25/scripts/record.py $1 bat/$n out/$n.$1.json work/$n.$1"; fi
  [ -s out/$n.$1.json ] || systemd-run --user --scope -q -p MemoryMax=500M -p MemorySwapMax=0 python3 -B $c > out/$n.$1.log 2>&1; rc=$?; [ -s out/$n.$1.json ] || rc="$rc NO OUTPUT"; echo "$(date '+%-I:%M:%S %p') $n $1 exit $rc"
done; echo ALLDONE
