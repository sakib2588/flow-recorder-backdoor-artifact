# Second-opinion vote. Written 9:48 PM, 2026-12-22, before any score of a pruned model of the T2 run exists
Idea: train two forests on the same (possibly poisoned) rows, one on all inputs, one on the inputs that no measured edit reaches. Raise an alarm if either score is above the threshold, that is, use the larger score.
Data: the scores saved by T2, no new training. Units: UNSW-NB15 nProbe 73 with c2 and with w1, CIC-IDS-2017 nProbe 73 with c2. Seeds 5309, 3407, 9001. Thresholds 0, 0.05, 0.1, 0.2, 0.3, 0.5.
True by construction, not results: an edit inside the battery cannot change the blind score, and at one threshold the vote never catches fewer attacks than the full model alone.
Open, and therefore tested: how many edited attacks still pass, how many false alarms are added, and whether the vote removes the recall loss of using the blind model alone.
Added = accepted share of edited attacks by the poisoned pair minus the larger of the clean pair and the label-noise pair.
A cell PASSES if on every seed added is at most 0.10, recall on all test attacks is at most 0.02 below the clean full forest, and false alarms are at most 0.02 above it.
Second reading, reported beside it: the same, with recall compared with the undefended poisoned forest.
STRONG: all 18 cells (3 units, 6 thresholds) pass. USEFUL: every threshold from 0.05 to 0.3 passes in all 3 units and the vote passes more cells than the blind forest alone. Otherwise NOT SUPPORTED.
Reported always: raw accepted share of edited attacks. At 1 percent flipped labels the label-noise forest itself accepts about a third of attacks at 0.5 on UNSW-NB15, and the vote cannot repair that.
Lead expectation: passes on UNSW-NB15 at every threshold. At 0.5 on CIC-IDS-2017 the recall gate probably fails, because the undefended poisoned forest already fails it there.
Limits: an edit outside the battery that reaches the blind inputs is not covered. If T1 shows that larger edits escape the 22-field list, the blind list must grow.
