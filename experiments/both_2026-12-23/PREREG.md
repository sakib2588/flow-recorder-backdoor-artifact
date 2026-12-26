# Does the CWR backdoor need the flag AND the latency together? Rules, frozen before any new seed (December 23, 2026)
Why: seen after the fact on UNSW-NB15, seeds 5309, 3407, 9001 (accecn_2026-12-23/why.py). This is the repeat on seeds that this question has not seen, and on a second dataset.
Data: stored nProbe tables, UNSW-NB15 (confirm/wide/edits_nprobe.npz) and CIC-IDS-2017 (confirm/cic_wide_nprobe.npz, block split as in the paper). Forest, scaling, dose (1 percent of the fit rows, UNSW 8,201) and draws as in the paper (edit_attack.py).
Seeds: 6143, 8837, 2467. Seed 5309 is the code test and does not count.
Arms, on the test attacks whose record the edit changes: plain. flag = only the flag fields of the recorded edit written into the stored row. latency = only the latency fields. both = these two groups. full = the recorded edit.
Added = accepted by the backdoored forest minus accepted by the clean forest of the same seed.
Rule per dataset, read at the strict threshold and at 0.1, all three seeds:
- NEEDS BOTH: full adds at least 0.50, and flag and latency each add at most 0.05, at both thresholds.
- ONE IS ENOUGH: flag or latency alone adds at least 0.50 on all three seeds at one of the two thresholds.
- UNCLEAR: anything else. If full adds less than 0.50 the dataset is uninformative.
The other thresholds (0.05, 0.2, 0.3, 0.5) are reported and decide nothing. Checks: health gate (recall loss and extra false alarms at most 0.02), and both must equal full within 0.02, else a third group of fields matters and that is said first.
Expected (GUESS): UNSW needs both. CIC unclear, because 18 percent of its harmless flows already have zero latency.
Limits: rows put together from two recordings are not real flows. They show what the saved model uses, not an attack.
