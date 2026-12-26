#!/bin/bash
# usage: twice.sh CAPTURE   records the same capture twice and compares the two tables
cd "$(dirname "$0")/../.."; D=$(mktemp -d /dev/shm/rec_XXXX); /usr/bin/distrobox enter ntop -- /bin/true < /dev/null
for x in a b; do .venv/bin/python novelty/recorded/recorder.py "$1" $D/$x 2>&1 | tail -3 & done; wait
cmp $D/a.sorted $D/b.sorted && echo "SAME TABLE"; diff $D/a.sorted $D/b.sorted | grep -c '^<'; diff $D/a.sorted $D/b.sorted | head -c 1800; echo; head -1 $D/a.sorted; tail -5 $D/a/nprobe.log; echo $D
