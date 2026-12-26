# Step 0 rules, frozen before any model of this study (December 23, 2026)
Question: does the label-flipped CWR backdoor still implant on UNSW-NB15 when the original attack flow of every poison row is taken out of training?
Data: results/recorded/confirm/wide/edits_nprobe.npz (nProbe, 73-field template, 67 inputs, edit c2 = CWR on client packet 2). Split, scaling, forest (100 trees) and poison draw as in novelty/recorded/edit_attack.py.
Runs: seeds 5309, 3407, 9001. Doses 820 and 2,050. For each: draw the originals, remove them from the fit rows, then train clean model, label-noise model (originals unedited, labeled benign) and trigger model (originals with the edit, labeled benign). 18 forests.
Added = accepted share of edited test carriers in the trigger model minus the larger of the clean model and the label-noise model. Threshold strict = 99th percentile of the model's own benign validation scores. Also 0.05, 0.1, 0.2, 0.3, 0.5.
Gate, against the clean model without the same originals: clean recall at least 0.70, recall loss at most 0.02, extra false alarms at most 0.02.
Verdict at the strict rule, dose 2,050. PASS: added at least 0.50 with the gate on 3 of 3 seeds. STOP: added under 0.10 on 3 of 3 seeds. UNCLEAR: anything else. Dose 820 and the other thresholds are reported and do not change the verdict. No extra seeds.
Known before: with the originals kept, 820 copies give +0.71 to +0.79 (supplement, dose table). On CIC-IDS-2017 with originals removed, +0.852 and +0.853 (two development seeds, 1 percent dose).
Expected: PASS, guess 0.6 to 0.8.
