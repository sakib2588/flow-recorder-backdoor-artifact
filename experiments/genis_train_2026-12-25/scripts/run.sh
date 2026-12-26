#!/bin/bash
# GeNIS training test on the PC. One step at a time, finished steps are skipped. Writes only into /dev/shm/c4_genis.
set -u; H=/dev/shm/c4_genis; cd $H; R=/data/novelty_h1h5/repo; export PYTHONDONTWRITEBYTECODE=1; P="nice -n 10 $R/.venv/bin/python -B"
free_ok(){ while [ $(awk '/MemAvailable/{print int($2/1024)}' /proc/meminfo) -lt $1 ]; do echo "$(date '+%-I:%M %p') waiting for $1 MB"; sleep 30; done; }
B="$P build.py $H /mnt/Windows/datasets/GeNIS/1-packets $R/results/recorded/external/go-flows $H/work $H/out"
for c in benign-admin-activity attack-bruteforce-ssh benign-background-activity attack-bruteforce-smb attack-bruteforce-ssh-ftp benign-user-activity attack-dos-slowloris attack-dos-hulk; do free_ok 5000; timeout 1500 $B record $c; rc=$?; echo "$c exit $rc"; [ $rc -eq 0 ] || exit 1; done
free_ok 4500; timeout 900 $B join genis-ground-truth.csv; rc=$?; echo "join exit $rc"; [ $rc -eq 0 ] || exit 1
for t in nprobe goflows; do free_ok 4500; PAIR_DIR=$H/out timeout 3000 $P pair_genis.py $R confirm genis_$t given $H/out/$t.jsonl 2711 4421 6029 7457 8663; rc=$?; echo "$t exit $rc"; [ $rc -eq 0 ] || exit 1; done
echo ALLDONE
