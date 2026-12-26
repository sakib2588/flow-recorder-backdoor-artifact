#!/bin/bash
# rebuild every changed file from pre_r112
set -e; cd "$(dirname "$0")"; B=../reviews_round12_2026-12-23/pre_r112; R=../rewrite_2026-12-21
cp $B/tables/{tab_scope,tab_verdicts_f,tab_onehop,tab_runs}.tex $R/tables/
python3 -B apply_rest.py; python3 -B apply_supp.py
sed -i 's/as Section S41 of the supplementary material shows\.}/as Section S41 shows.}/' $R/tables/tab_onehop.tex
sed -i 's/Details names the sections of the supplementary material\./Details names the sections of this document./' $R/tables/tab_runs.tex
python3 -B yaf_text.py
