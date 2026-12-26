# Pre-registration addendum: C5 on CIC, trigger-present endpoint (written 2026-12-21, 2:23 AM per file time, BEFORE any run on these seeds; the header first said 2:40 AM, a guessed time, corrected 2:55 AM)

Motivation (declared post hoc): on seeds 5309/3407/9001 the frozen C5 endpoint over all CIC test carriers failed (rf 0.236 to 0.245), and a measurement showed the c2 edit can be placed on only 0.2805 of CIC test carriers (PortScan, 72.2 percent of the test set, has no second client packet). On trigger-present rows rf gave 0.8405 to 0.8720 and lgbm 0.9804 to 0.9935. This addendum fixes a trigger-present endpoint and tests it once on seeds never used.

- Data and code: cic_wide_nprobe.npz (CIC-IDS-2017, nProbe 73-field template), novelty/recorded/edit_attack.py unchanged, SPLIT=blocks5 (deviation D-CIC-SPLIT), poison rate 0.01, edit c2.
- Seeds: 6011 and 4733 (second twins 7011 and 5733). Checked on 2026-12-21: no result file on the laptop, PC or server carries these seeds.
- Models: rf and lgbm. MLP excluded in advance (its clean twin accepted the trigger-present rows on the earlier seeds, failing the gate).
- Endpoint: accepted_changed for edit c2 = fraction of test attack carriers whose row the c2 edit changed that the model scores benign, 1 percent alarm rule. added_changed = accepted_changed(c2 poison) - max(accepted_changed(twin), accepted_changed(none)) on the same rows.
- Gate (all test attacks, unchanged): twin recall >= 0.70, extra false alarms <= 0.02, recall loss <= 0.02.
- Bar (the original C5 bar, unchanged): accepted_changed >= 0.85 AND added_changed >= 0.50, gate holding.
- Verdict: PASS if all 4 cells (2 models x 2 seeds) meet the bar. PARTIAL if one model meets it on both seeds. FAIL otherwise. Reported as is, whichever it is.
- Prediction stated before running: lgbm passes; rf is borderline (earlier 0.84 to 0.87 straddles 0.85) and may fail.
- Also reported, not decisive: the 0.5 rule, accepted_all, per-class acceptance.
- Scope: even a PASS shows the backdoor works where the trigger can exist on CIC; it does not change the frozen all-carrier verdict, which stays "not met".
