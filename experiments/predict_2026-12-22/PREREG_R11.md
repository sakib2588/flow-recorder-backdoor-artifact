# R11, predicting backdoor strength on an unseen recorder. Rules written 2026-12-22, before any Argus forest is trained

## Claim under test
In a random forest at the strict alarm rule, how strongly a one-packet trigger implants can be predicted before poisoning, from the recorder's own clean and edited
training-day recordings. pred = reach x (1 - exp(-k z^2)), z = m x mtry / p, k = 28.65.
reach, m and p are the values printed by code/predict.py (p = model inputs, mtry = int(sqrt(p)) = inputs a tree may use at each split). k and all rival constants come from
code/fit_known.py, fitted on 14 known UNSW-NB15 cells (go-flows, nProbe, NFStream). The FORM was chosen after seeing those 14 cells, so only the tests below are evidence.
On the known cells, leaving one recorder out: error 0.086; best rival (m/p) 0.107; m alone 0.171; constant 0.223; reach alone 0.297.

## Fixed setup
UNSW-NB15, 80 captures, the paper's day split, 1 percent dose, 100 trees, health gate and scoring. Seeds 5309, 3407, 9001. Outcome of a cell: accepted_all of version v under poison v
minus accepted_all of version v under label noise ("none"), strict rule, median over seeds. The 0.5 cut is reported beside it and not predicted.
Known in advance: the reach of Argus on one test-day slice (battery/argus.json), which guided the choice of cells. No Argus poisoning exists.
Predictions for every cell and every rival are written with file hashes to PREDICTIONS_R11.json before any Argus forest is trained.

## Test 1, unseen recorder: Argus with 20 inputs and with about 40 inputs (same packets, same rows)
Primary cells in both tables: tL (TTL, last packet), wL (window, last), sL (DSCP, last), sA (DSCP, every packet), dL (last packet delayed 1 ms).
Zero-reach cells t1, w1, c2, p2, and low-reach t2: must land within 0.02 (t2 within 0.05) of prediction. They earn no credit. A miss is a bug hunt before anything else is read.
A cell is uninformative if its health gate fails on 2 or 3 seeds.
PASS, all of: (a) mean absolute error over primary cells <= 0.15; (b) lower than EVERY rival of fit_known.py, and by at least 0.05 against constant, constant*reach, reach alone and
m alone; (c) the ten predictions span at least 0.20; (d) wL is weaker with 40 inputs than with 20 on 3 of 3 seeds.
PARTIAL: (a) holds and it beats reach alone and the constant by any margin, but (b), (c) or (d) fails. FAIL: anything else.

## Test 2, cause: does the share of trigger fields set the strength? nProbe 67 inputs, edits t2 and w2 (m = 1)
Arm F: max_features 2, 8, 16, 33. Predictions 0.03, 0.34, 0.80, 1.00. Arm P: 67 meaningless columns added (row-shuffled copies), 8 columns per split as before. Predictions 0.34 to 0.10.
The unpadded value at 8 is known (0.18 and 0.13) and earns no credit; its error against the formula (0.16 to 0.21) is disclosed.
Arm F alone is confounded, since max_features also changes the forest. Arm P keeps the forest setting. The strict threshold, recall and false alarms are reported for every run.
CAUSE SUPPORTED: arm P lowers the added acceptance on 3 of 3 seeds for both edits AND arm F rises with every step in the medians for both edits.
CAUSE PARTIAL: only one arm holds. NOT SUPPORTED: neither. Mean absolute error of the unknown points is reported in every case.

## What failure means
Test 1 fails, Test 2 holds: field dilution is a cause but the formula does not transfer, and the paper says so. Both fail: the paper keeps only "reach is necessary and not
sufficient" and reports the formula as an exploratory fit that did not hold. No rule changes after results. Every run is reported.

## Amendment 1, 2026-12-22, 4:24 PM, before any Argus table exists in full and before any Argus forest
- dL (1 ms delay on the last packet) is replaced by tA (TTL changed on every packet) as the fifth primary cell. Reason, seen in recordings only: with the 120 s status interval the
  delay changes how many records Argus writes (4,520 against 4,517 on the slice), so edited and unedited rows cannot be paired.
- Argus runs with -S 120 (the active timeout of the other recorders), -J and -Z. The wide table keeps every listed field that is not empty or constant, so its input count is known only
  after the build. If it has fewer than 30 inputs, p is reported and the predictions use the real p.
- Fact found on synthetic packets: Argus does not take its window value from a closing FIN packet.

## Amendment 2, 2026-12-22, 4:35 PM, after a code review by two AI reviewers, before any Argus training table and any result of arms F or P
- Padding columns are shuffled inside each day, so no test-day value enters training. The arm had started with the older shuffle and was stopped before any poisoned model was read. Its file is kept in superseded/.
- The wide table keeps a field if it varies on the TRAINING day. Edited and untouched rows must also agree in start and end time.
- Clause (c) uses all ten primary predictions. If fewer than 6 of the 10 primary cells pass the health gate, Test 1 is UNINFORMATIVE. Clause (d) also needs wL to pass the gate in both tables.
- The judge checks that each result file comes from the hashed table and the right arm, and prints the 0.5 cut, recall and false alarms for every cell.
