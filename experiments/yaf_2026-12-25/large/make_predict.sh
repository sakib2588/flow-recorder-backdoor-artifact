#!/bin/bash
# edited copies, then the first writer's predictions. No recorder runs here.
set -u; H=~/research/papers/C4_attack-success; W="core"; L=$H/yaf_2026-12-25/large; G=$H/genis_2026-12-23/data
one(){ n=$1; src=$2; who=$3; [ -s $L/bat/$n/edits.json ] || { rm -rf "$L/bat/$n.part"; nice -n 10 "$W/.venv/bin/python" -B "$W/novelty/recorded/battery.py" make "$src" "$L/bat/$n.part" "$who" > $L/bat/$n.make.log 2>&1 && mv "$L/bat/$n.part" "$L/bat/$n"; }; [ -s $L/pred/$n.json ] || nice -n 10 python3 -B $L/../scripts/predict_yaf.py "$L/bat/$n" $L/pred/$n.json > $L/pred/$n.log 2>&1; echo "$(date '+%-I:%M %p') $n $(tail -1 $L/pred/$n.log)"; }
one bruteforce-smb $G/bruteforce-smb.pcap 192.168.132.99; one bruteforce-ssh $G/bruteforce-ssh.pcap 192.168.141.99; one dos-hulk $G/dos-hulk.pcap 192.168.132.99; one dos-slowloris $G/dos-slowloris.pcap 192.168.132.99
for d in monday tuesday thursday friday; do one $d $L/cap/$d.pcap 192.168.10.; done; echo ALLDONE
