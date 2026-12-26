#!/bin/bash
# part A
set -u; J=$(pwd); R=/data/novelty_h1h5/repo; O=/data/research/c4_pc/grader_2026-12-24/A; I=/data/novelty_h1h5/scratch/fill; mkdir -p $O; cd $R || exit 1; S="5521 3989 8191"; bad=0
go() { n=$1; shift; env "$@" DROP_FILE=$J/lists/mask_elshehaby_joined.txt MODELS=rf OUT=$O/$n.jsonl nice -n 10 .venv/bin/python -I novelty/recorded/compare_defenses.py $S > $O/$n.log 2>&1; e=$?; echo "$(date '+%I:%M %p') $n exit $e"; [ $e = 0 ] || bad=1; }
case $1 in
unsw) go unsw_w1_c2 TABLE=results/recorded/confirm/wide/edits_nprobe.npz EDITS=w1,c2;  go unsw_t2 TABLE=$I/edits_nprobe_t2w2.npz EDITS=t2;;
cic) go cic_c2 TABLE=results/recorded/cic_wide/cic_wide_nprobe.npz EDITS=c2 SPLIT=blocks5 PRESENT=1;;
esac
[ $bad = 0 ] && echo GROUP_DONE || { echo GROUP_FAILED; exit 1; }
