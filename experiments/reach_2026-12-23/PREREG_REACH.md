# Reach check. Written 12:08 AM, December 23, 2026, before the reach of any T2 cell was computed
Formula, proposed by the CRITIC agent from the tranalyzer2 and Argus results (random forest, UNSW-NB15): at the cut 0.5
  accepted share of edited attacks = reach + (1 - reach) x accepted share of the label-noise model on the same edited attacks.
Reach = share of scored test attacks whose record, in the inputs the model uses, is changed by the edit. It needs no model.
Data: every finished T2 cell (falarm_2026-12-22/out/scores), where the poisoned edit and the test edit are the same. The formula was not fitted on them. Honest limit: the T2 log prints accepted shares and the lead has seen some of these lines, so this is a check on other cells and not a blind test.
HOLDS: mean absolute error at most 0.05 over all cells and at most 0.10 in every cell (mean of the seeds). Cells with reach between 0.1 and 0.9 are judged apart by the same limits. With no such cell the report says that only the two ends were tested.
Shown beside it, deciding nothing: cut 0.1, the strict rule, the same edit after 1 and 4 more hops, and how often the clean model accepts.
FAILS otherwise, and the cells that break it are listed.
