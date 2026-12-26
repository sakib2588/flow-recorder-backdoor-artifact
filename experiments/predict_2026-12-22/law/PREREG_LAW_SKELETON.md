# A predictor of packet-trigger survival, corrected and tested out of sample. Skeleton, 2026-12-22, written before the correction is chosen or any new recorder trained
Two two AI assistants fill the two placeholders: [CORRECTION] the position term and how it joins m, and [REACH] which edits reach CICFlowMeter. two AI reviewers then review the filled version. Nothing here is a result.

## Question
Does a predictor computed only from clean and edited TRAINING-day recordings forecast how strongly a one-field packet edit survives a random forest on a recorder it was never fit on, once the position of the trigger value is accounted for?

## Fixed setup (unchanged from the paper, stated so it cannot drift)
UNSW-NB15, random forest 100 trees, 1 percent dose, time-ordered 80/20 fit and validation of the training day, strict rule (99th percentile of clean validation benign) and the 0.5 cut reported beside it. Seeds 5309, 3407, 9001. Health gate: twin recall at least 0.70, recall loss and extra false alarms at most 0.02. Outcome = added acceptance (accepted under the edit minus under no edit) over the test attacks the clean twin catches. No test row, and no trained model, feeds the predictor.

## Known recorders (the predictor's constant may be fit on these) vs held out
Known families: go-flows, nProbe (every template already measured), NFStream. These are the 14 calibration cells.
Held out for the strength law: Argus (already recorded; but the position idea was FOUND on Argus, so Argus is the weakest, least-blind fold).
New, never used for anything: CICFlowMeter (installed 2026-12-22, no sudo). Its reach profile is [REACH]; most of our edits cannot reach it, so it mainly tests the reach gate and adds a small number of fresh strength points.

## The correction, computable from training recordings only
[CORRECTION]  (per-input position/isolation term, exact definition, and how it multiplies or replaces s_j inside m; must be checked against the nProbe w2 counterexample, where the trigger value is just above a dense attack spike yet survival is low)

## Test 1, the strength law (confirmatory): leave-one-recorder-out on the known families + Argus
Refit the one constant on all families but one, predict the held-out family, for the current form and the corrected form. [PASS BAR] the corrected form lowers the mean absolute out-of-sample error on the folds that are blind to the mechanism (go-flows, nProbe, NFStream), and does not raise it on Argus, by a margin fixed here before the runs. Report both forms' errors per fold. Honest-negative clause: if the corrected form does not lower blind-fold error, we report that the position idea does not generalize and keep the original predictor.

## Test 2, a fifth recorder (confirmatory for reach, exploratory for strength): CICFlowMeter
Refit the chosen form on all known families, freeze predictions for every edit on CICFlowMeter BEFORE recording, record the UNSW captures, build the table, train three seeds, judge. The edits that cannot reach it must come out near 0 (reach gate); the edits that can ([REACH]) test the strength term out of sample. Pre-registered bar stated once [REACH] is known.

## Limits stated in advance
One dataset. The position idea was found after the Argus miss, so Test 1's Argus fold and any use of it is exploratory; only the blind folds and CICFlowMeter are confirmatory. CICFlowMeter's thin field set means it cannot carry the strength law alone. No claim of a new attack; this is a predictor of when a defense is evaded, for defenders to use.
