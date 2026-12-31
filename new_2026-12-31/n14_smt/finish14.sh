set -e
cd "$(dirname "$0")"
scp -q -o BatchMode=yes "second machine:/dev/shm/c4_r2_n14/{go.jsonl,rerun.jsonl,rerun_index.json,run.log}" out/ || for f in go.jsonl rerun.jsonl rerun_index.json run.log; do ssh -o BatchMode=yes second machine "cat /dev/shm/c4_r2_n14/$f" > out/$f; done
tail -4 out/run.log; python3 merge14.py; python3 facts14.py
python3 replay14.py write goflows out/goflows.jsonl; timeout 100 python3 replay14.py score goflows out/goflows.jsonl
