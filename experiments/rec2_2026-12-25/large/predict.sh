#!/bin/bash
# usage: predict.sh NAME...   edited copies, checked against the YAF test, then both predictions. No recorder runs here.
set -u; H=~/research/papers/C4_attack-success; R=$H/rec2_2026-12-25; L=$R/large; Y=$H/yaf_2026-12-25/large; W="core"
for n in "$@"; do
  case $n in bruteforce-smb|dos-*) src=$H/genis_2026-12-23/data/$n.pcap; who=192.168.132.99;; bruteforce-ssh) src=$H/genis_2026-12-23/data/$n.pcap; who=192.168.141.99;; *) src=$Y/cap/$n.pcap; who=192.168.10.;; esac
  if [ ! -s $L/bat/$n/edits.json ]; then [ -e $L/bat/$n.part ] && { echo "$n: unfinished folder, stop"; exit 1; }; nice -n 10 "$W/.venv/bin/python" -B "$W/novelty/recorded/battery.py" make "$src" "$L/bat/$n.part" "$who" > $L/bat/$n.make.log 2>&1 && mv $L/bat/$n.part $L/bat/$n || { echo "$n: make failed"; exit 1; }; fi
  cmp $L/bat/$n/edits.json $Y/bat/$n/edits.json || exit 1
  diff <(cd $L && stat -c '%s %n' bat/$n/*.pcap | sort -k2) <(grep " bat/$n/" $Y/BAT_FILES.txt | sort -k2) > /dev/null || { echo "$n: sizes differ from the YAF test"; exit 1; }
  for s in nfsim tstatsim; do [ -s $L/pred/$n.$s.json ] || nice -n 10 python3 -B $R/scripts/predict.py $s $L/bat/$n $L/pred/$n.$s.json > $L/pred/$n.$s.log 2>&1 || { echo "$n $s failed"; exit 1; }; echo "$(date '+%-I:%M %p') $n $s $(tail -1 $L/pred/$n.$s.log)"; done
done; echo ALLDONE
