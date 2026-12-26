# D1 pilot: reach-blind label check. Rules fixed on 2026-12-22 before any forest of this study was trained.
Planned by an AI assistant, checked by an AI assistant, approved by the author. DEVELOPMENT study: a pass here is not a result for the paper, it only opens the confirmation study (needs a new yes from the author).

## Data and attack
CIC-IDS-2017, nProbe 73-field template, 67 inputs, edit c2 (CWR flag, client packet 2), random forest of 100 trees, seeds 42, 123, 2026. Table, blocks5 split, preprocessing, forest, picks, alarm rules and test sets are those of compare_defenses.py with the settings of r10/run_gate.sh cic (EDITS=c2 SPLIT=blocks5 PRESENT=1). Recall is over all test attacks as in allatt.py.
Poison: n = 1 percent of the fit rows. The edited copies of the picked attack flows are added with a benign label.
- MAIN condition: the ORIGINALS of the picked flows are removed from the fit rows everywhere (clean twin, label-noise model, poisoned model, every defense). The base is B = fit rows minus originals.
- CLEAN condition: the defense runs on B with no poison.

## Reason for the main condition (step 1, no training, out/step1_cic.txt, out/step1_unsw.txt)
The edit changes no unreached field, so with originals kept every copy has an attack-labeled row with the same key. With originals removed, 0.195 (seed 42) and 0.203 (seed 123) of the CIC copies share a key with another attack row, and at most 0.0001 on UNSW.

## Method and arms
Key = the 40 unreached inputs rounded to 3 significant digits. Rows with one key form one group. Each group gets one of 5 folds at random (generator [seed, 5]). All arms use the same folds.
Label check with view V: for each fold, train the forest (same seed) on the other four folds with the inputs in V, score the held-out rows. A row labeled benign with score >= 0.5 is dropped. Then the final forest is trained on all 67 inputs.
1. blind: V = the 40 inputs outside the 27-field reach list. This is the method.
2. all: V = all 67 inputs.
3. random: V = 40 inputs, after hiding 27 drawn at random from the 67 (generator [seed, 27]). The number of c2 fields left visible is recorded.
4. match: no model. A benign-labeled row is dropped if any attack-labeled row has the same key.
MAIN runs the four arms. CLEAN runs arms 1, 2 and 4. The threshold, folds and rounding are never tuned.

## Measures
accepted = share of edited test attacks passed as benign. added = accepted - max(accepted by the clean twin, accepted by the label-noise model). Rules: strict (99th percentile of clean validation benign scores) and cut 0.5. Gate against the clean twin: twin recall >= 0.70, recall loss <= 0.02, extra false alarms <= 0.02. Also: share of copies dropped, by attack class, and share of true benign rows dropped.

## Decision
A seed is INFORMATIVE if the undefended poisoned model has added >= 0.50 at both rules. If fewer than 2 seeds are informative the pilot is UNINFORMATIVE and nothing is concluded.
A seed FAILS if, for the blind arm, at either rule in MAIN added > 0.02 or the gate is false, or in CLEAN the gate is false at either rule, or more than 5 percent of true benign rows are dropped in either condition.
STOP if 2 or more informative seeds fail. Otherwise CONTINUE. If the first two informative seeds both fail, the third is not run and is reported as not run.
Side findings, stated whatever the result: if the all arm also meets the same limits in 2 or more seeds, hiding the reached fields is not needed and that claim is dropped. If the match arm meets them, it becomes the method.
One rerun is allowed, only for a code bug that is written down. Wording: "removes the measured backdoor inside the health gate in N of 3 development seeds" or "does not".

## Readings fixed after the code was written, before any run on a development seed
The label-noise model is trained on B plus the unedited originals labeled benign. Folds are drawn per condition. Side findings count informative seeds only, and the match arm must also pass the gate and the 5 percent limit in CLEAN. The all arm must pass the same CLEAN limits. The wording line counts informative seeds only. A smoke run with 60,000 fit rows and seed 1 was made to test the code (out/smoke.jsonl). It is not a result and changed no rule.

## Changes after review by two AI reviewers (both SAFE TO RUN), before any run on a development seed
The all arm also runs in CLEAN, so that the bar for dropping the blindness claim equals the bar for the method. The script refuses any split, test filter, edit or reach list other than those above, and a blind view that shows a field c2 changes. Copies dropped by class are stored as count, total and share. The wording says "does not" on STOP. Not changed: grouped folds keep a poison copy apart from its exact look-alikes in every model arm, which can only make the model arms look worse, and the match arm uses those look-alikes. The random folds are not balanced by size, and all arms share them. Seeds are run one at a time and the third is skipped if the first two informative seeds fail.
