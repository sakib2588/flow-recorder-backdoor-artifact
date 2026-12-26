# E4, the CIC cost of reach-pruning on a split with a normal share of port scans. Written 12:22 AM, December 23, 2026, before any model on this split
Approved by the author at about 12:20 AM ("Ya. Go blast mode", in reply to the question about 18 forests on a fairer CIC split).
Why: the coin split of the paper puts 99 PortScan flows in training and 158,641 in the test. The cost of pruning on CIC (recall loss 0.36, of it PortScan 0.50) may come from that split. Seen before writing: flows per class and block, and all results on the old split.
Split: the same 398 five-minute blocks. Each block is led by its most frequent attack class, or by benign traffic if it has none. Inside each group, blocks alternate in time order, the first one trains. Every fifth training block of a group validates. Nothing else changes: table, recipe, drop list, 1 percent dose, 100 trees, seeds 5309, 3407, 9001.
Expected counts for PortScan by this rule: 47,494 on the training side and 111,246 in the test. Stop with NO VERDICT if the fit part has fewer than 10,000.
Arms: all inputs and pruned inputs, each clean twin, label noise and CWR poison. 18 forests.
Added = accepted share of edited test attacks minus the larger of twin and label noise. Gate as in the paper: full clean recall at least 0.70, recall loss at most 0.02 and false alarms at most 0.02 higher than the full clean model, all test attacks, same threshold.
INFORMATIVE: the CWR backdoor with all inputs has added acceptance of at least 0.50 on every seed at 0.1. Else NO VERDICT.
PASS: at thresholds 0, 0.1 and 0.5, on every seed, pruned clean and pruned poisoned pass the gate, and added is at most 0.10. The zero in added is by construction, so the open part is the gate.
If PASS: the paper shows both splits, and says that the cost on the old split comes with 99 training port scans. The old split is not replaced.
If FAIL: the cost is real on both splits and is reported so. Loss per class is printed for classes with at least 1,000 test flows.
Limits: neighboring blocks can share sessions, as in the old split. One data set. The split was chosen after the problem was seen.
Forecast: PASS 0.45 (EVIDENCE agent, GUESS).
