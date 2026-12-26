#!/bin/bash
# second writer's frozen predictions, one capture at a time, after the first writer's run has finished with it. No recorder runs here.
set -u; L=~/research/papers/C4_attack-success/yaf_2026-12-25/large; S=~/research/papers/C4_attack-success/yaf_writer2_2026-12-25; cd $S && md5sum -c --quiet FROZEN2.md5 || exit 1
for n in bruteforce-smb bruteforce-ssh dos-hulk dos-slowloris monday tuesday thursday friday; do
  k=0; while [ ! -s $L/pred/$n.json ]; do sleep 20; k=$((k+1)); [ $k -gt 270 ] && { echo "gave up on $n"; exit 1; }; done
  [ -s $L/pred2/$n.json ] || nice -n 10 python3 -I -B $S/predict2.py $L/bat/$n $L/pred2/$n.json > $L/pred2/$n.log 2>&1; echo "$(date '+%-I:%M %p') $n exit $?"
done; echo ALLDONE
