# LightGBM at all six alarm thresholds. December 23, 2026. Written before the run
Approval by the author: "ya", 9:05 PM, to steps 1 to 3. Same tables, poison, splits, seeds and training code as the stored runs, but every flow score is kept.
**Known before:** the strict rule and the 0.5 cut are stored already. At 0.5 the packet-1 trigger passes go-flows and not nProbe. At the strict rule it does nothing on UNSW-NB15. The four thresholds between, 0.05, 0.1, 0.2 and 0.3, are the open part and decide.
**Cells:** UNSW-NB15 and CIC-IDS-2017, go-flows and nProbe 44 fields. Models: clean, label noise, typed, packet 1, packet 2. Seeds 5309, 3407, 9001. 1 percent dose. 60 fits.
**Added acceptance** = accepted share of the poisoned model minus the larger of clean and label noise, on the same edited test attacks.
**Guards.** (1) Repeats the stored accepted shares at 0.5 and at the strict rule to 0.001, else STOP and say so. (2) Health gate: clean recall at least 0.70, extra false alarms at most 0.02, recall loss at most 0.02. (3) Positive control: packet 2 through nProbe adds at least 0.30 on every seed. A threshold that fails (2) or (3) is NOT READABLE.
**Word for one threshold and dataset:** HOLDS: packet 1 adds at least 0.5 through go-flows and at most 0.05 through nProbe, every seed. FAILS: readable and not HOLDS.
**Word for LightGBM:** CARRIES OVER if HOLDS at all four open thresholds on both datasets. ONE DATASET if on one. Else PARTLY, with the count.
**The paper says, written now.** CARRIES OVER: "the difference holds for two model families from 0.05 to 0.5". Else: only the thresholds and datasets where it holds, and the rest as a limit.
**Beside it, not deciding:** the typed-poisoned model tested with the typed trigger and with the edited packet, for the forest and LightGBM.

## Correction, 9:24 PM, written before the second run
The first run STOPPED at guard 1: largest difference 0.89 to the stored values, nearly all in go-flows on CIC-IDS-2017, seed 5309. Cause: our error. The stored training code sets `n_jobs=6`, this run used 4 threads, and LightGBM repeats itself only at the same number of threads. The judge printed no threshold and no verdict, and only the strict rule and the 0.5 cut, both stored before, were looked at to find the cause. Second run: 6 threads, nothing else changed, same rule, same judge. If guard 1 stops it again, LightGBM at the other thresholds is not reported.
The first run is kept as a finding on its own: that one LightGBM cell depends on the number of threads.
