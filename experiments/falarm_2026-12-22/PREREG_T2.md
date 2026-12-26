# T2, which claims depend on the alarm threshold. Written 9:14 PM, 2026-12-22, before any full run
Why: on UNSW-NB15 the strict rule is a threshold of 0, so one tree raises the alarm. Two AI reviewers named this as the first problem. Rules proposed by the REVIEWER agent, adopted by the lead.
Not blind: the values at threshold 0 and at 0.5 of these cells are known from the paper, and tree_sweep.jsonl showed the UNSW CWR hop loss at 0.01 and 0.05 and none at 0.1. New are the other thresholds for all other cells.

Models: random forest, 100 trees, recipe of the paper, seeds 5309, 3407, 9001. Script code/save_scores.py saves every score. Check first: at threshold 0 (UNSW) and 0.5 the values must agree with the published ones within 0.01, else stop.
Thresholds: a flow raises an alarm if its score is above 0, 0.05, 0.1, 0.2, 0.3, 0.5. Realized false alarms are printed. We sweep thresholds and not rates, because threshold 0 already gives the most alarms this forest can give.
Added = accepted share of edited test attacks minus the larger of clean twin and label-noise model, same seed and threshold.
Gate, same threshold: twin recall at least 0.70, recall loss at most 0.02, extra false alarms at most 0.02, all test attacks. A pruned model is compared with the clean full model.
Bars, every seed, gate passing: implants at least 0.50. No effect, or removed by pruning, at most 0.10. Hop removes, at most 0.10 after one hop and at least 0.50 before. Hop weakens, a drop above 0.10. Inputs per split, strength rises at 2, 8, 16, 33.
Words: GENERAL holds at all six. BOUNDED holds at 0.05, 0.1 and 0.2, state the range. ARTIFACT holds at 0 but not at both 0.05 and 0.1, and then it leaves abstract, highlights and contributions. Anything else: list the thresholds.
A gate failure is reported as a gate failure. No threshold, seed or edit is swapped after results are seen.

Left out, and said so: NFStream CWR and the CIC CWR hop, because their tables are not on this machine. The strength equation at other thresholds and 50, 200 and 500 trees follow as T2b if time allows. The strength equation was stated for the strict rule only.
