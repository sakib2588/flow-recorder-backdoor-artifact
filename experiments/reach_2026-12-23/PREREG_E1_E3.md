# Two recounts on stored T2 scores, no training. Written 12:10 AM, December 23, 2026, rules by the EVIDENCE agent, adopted by the lead
Not blind: EVIDENCE already saw that the pruned CIC forest fails its gate from threshold 0.05 on, and class recalls at two rules are in the paper.
## E1. Which CIC attack classes pay for reach-pruning?
Scores: cic_nprobe73 twin against cic_nprobe73_pruned twin and c2, all test-day attacks in row order, seeds 5309, 3407, 9001, thresholds 0, 0.1, 0.5.
PASS: on every seed and threshold, recall loss at most 0.02 on all non-PortScan attacks together and on every non-PortScan class with at least 1,000 test flows. Else FAIL, with the classes named.
Printed beside it: training flows per class in the fit part, because PortScan has 99 training flows against 158,641 test flows.
## E3. Is the backdoor only a replay of training attacks?
UNSW cells unsw_goflows t1, unsw_nprobe73 c2 and w1. Each scored test attack gets its largest cosine to any training attack in the fit part, on clean inputs, log scale and standardized as the model sees them. Strata: below 0.999, and 0.999 or more.
PASS: in the stratum below 0.999 (at least 1,000 test attacks) the added acceptance is at least 0.50 on every seed at thresholds 0.1 and 0.5, for all three cells. Else FAIL.
Known: at 0.5 the label-noise model alone accepts about 0.36, so added is capped near 0.64 there. The absolute share is printed too.
