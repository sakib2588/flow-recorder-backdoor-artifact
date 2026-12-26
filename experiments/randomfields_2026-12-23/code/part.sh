#!/bin/bash
# part.sh pc|laptop|server PART... ; PART is t2_SEED or w1c2_SEED. Frozen compare_defenses.py on every machine.
set -u; J=$(pwd); m=$1; shift; bad=0
case $m in
 pc) R=/data/novelty_h1h5/repo; T2=/data/novelty_h1h5/scratch/fill/edits_nprobe_t2w2.npz; P=$R/.venv/bin/python; O=/data/research/c4_pc/randomfields_2026-12-23;;
 laptop) R="core"; T2="$R/results/recorded/confirm/r11/t2w2/edits_nprobe.npz"; P="$R/.venv/bin/python"; O=experiments/randomfields_2026-12-23/out/laptop;;
 server) B=$HOME/fleet-work/c4_random; R=$B/repo; T2=$B/edits_nprobe_t2w2.npz; P="$B/py.sh"; O=$B/out;;
esac
mkdir -p "$O"; cd "$R" || exit 1
for x in "$@"; do s=${x##*_}; t=${x%_*}; if [ $t = t2 ]; then export TABLE="$T2" EDITS=t2; else export EDITS=w1,c2; unset TABLE; fi
 MODELS=rf DROP_FILE="$J/lists/random22_$s.txt" OUT="$O/$x.jsonl" nice -n 10 "$P" novelty/recorded/compare_defenses.py $s > "$O/$x.log" 2>&1; e=$?; echo "$(date '+%I:%M %p') $x exit $e"; [ $e = 0 ] || bad=1; done
[ $bad = 0 ] && echo PART_DONE || { echo PART_FAILED; exit 1; }
