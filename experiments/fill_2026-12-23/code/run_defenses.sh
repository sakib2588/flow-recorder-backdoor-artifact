#!/bin/bash
# Part C of RULES_FILL, one group per call: run_defenses.sh c1|c2|c3 . Runs the frozen scripts in the repo on the PC.
set -u; J=$(pwd); R=/data/novelty_h1h5/repo; O=/data/research/c4_pc/fill_2026-12-23/$1; I=/data/novelty_h1h5/scratch/fill; mkdir -p "$O"; cd $R || exit 1; PY="nice -n 10 $R/.venv/bin/python -I"; N=novelty/recorded; S="5521 3989 8191"; L=$J/lists; bad=0
go() { local name=$1; shift; env "${@:2}" OUT="$O/$name.jsonl" $PY $N/$1 $S > "$O/$name.log" 2>&1; local e=$?; echo "$(date '+%I:%M %p') $name exit $e"; [ $e = 0 ] || bad=1; }
case $1 in
c1) T="TABLE=results/recorded/cic_wide/cic_wide_nprobe.npz EDITS=c2 MODELS=rf SPLIT=blocks5 PRESENT=1"; for m in mask_abbasi_drop mask_elshehaby_unsw reach_drop_without_flags; do go cic_c2_$m compare_defenses.py $T DROP_FILE=$L/$m.txt; done;;
c2) T="TABLE=$I/edits_nprobe_t2w2.npz EDITS=t2 MODELS=rf"; for m in reach_pruned_drop reach_drop_without_ttl mask_abbasi_drop mask_elshehaby_unsw; do go unsw_t2_$m compare_defenses.py $T DROP_FILE=$L/$m.txt; done; go unsw_t2_bachl bachl_prune.py $T; go unsw_t2_severi severi_defense.py $T;;
c3) T="TABLE=$I/dual_edits_goflows.npz EDITS=t1 MODELS=rf"; go gf_t1_reach compare_defenses.py $T DROP_FILE=$L/reach_drop_goflows_p1.txt; go gf_t1_bachl bachl_prune.py $T; go gf_t1_severi severi_defense.py $T;;
esac
[ $bad = 0 ] && echo "GROUP_DONE $1" || { echo "GROUP_FAILED $1"; exit 1; }
