#!/usr/bin/env bash
# dry score on old recordings, then copy the 81 arm tables, check them, score three seeds. Starts nothing on the PC.
cd "$(dirname "$0")"; PY="$C4_ROOT/.venv/bin/python"; P=user@remote-host; L=out/chain.log; : > $L
say(){ echo "$(date +'%-I:%M %p') $*" >> $L; }
until [ -f models/5309_trigger.joblib ]; do sleep 5; done; sleep 5
nice -n 5 "$PY" -B score.py dry/arms dry/OUT.jsonl 5309 models > dry/dry.log 2>&1 && say "DRY OK" || { say "DRY FAILED"; exit 1; }
for i in $(seq 1 140); do timeout 25 ssh -o BatchMode=yes -o ConnectTimeout=8 $P 'grep -q "ACCECN rest DONE" /data/research/c4_pc/accecn/out/rec.log' 2>/dev/null && break; sleep 20; done
mkdir -p out/arms; timeout 300 ssh -o BatchMode=yes $P 'cd /data/research/c4_pc/accecn/out && tar cf - new1 new2 old2' | tar xf - -C out/arms
for a in new1 new2 old2; do n=$(ls out/arms/$a/17-2*.npz | wc -l); say "$a $n files"; [ "$n" = 27 ] || { say "MISSING CAPTURES, not scored"; exit 1; }; done
timeout 60 ssh -o BatchMode=yes $P 'cd /data/research/c4_pc/accecn/out && md5sum new1/*.npz new2/*.npz old2/*.npz' > out/arms.md5; (cd out/arms && md5sum -c ../arms.md5 --quiet) && say "copies equal" || { say "COPY DIFFERS"; exit 1; }
until grep -q "TRAIN DONE 9" out/train.log; do sleep 5; done; md5sum -c FROZEN.md5 --quiet && say "frozen files unchanged" || { say "FROZEN FILES CHANGED"; exit 1; }
powerprofilesctl set performance; rm -f out/OUT_*.jsonl
printf '%s\n' 5309 3407 9001 | xargs -P 2 -I{} sh -c 'nice -n 5 "$C4_ROOT/.venv/bin/python" -B score.py out/arms out/OUT_{}.jsonl {} models > out/score_{}.log 2>&1'
powerprofilesctl set balanced; say "SCORED $(cat out/OUT_*.jsonl | wc -l) of 18 lines"
