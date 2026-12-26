# Deviations from the pre-registration (commit 9c9bd5b)

## 2026-12-19, before any result other than Gate A (newest results/novelty file: gate_a.json, PC run of 19 Dec 2026)
1. Added recorded quantities, no analysis or pass-mark change: run_cell now saves per-row logit margins (benign minus
   attack) on stamped test rows for the poisoned model and the twin (`margin_stamped_poisoned`, `margin_stamped_twin`)
   and final losses (`train_loss_poisoned`, `test_loss_poisoned`, `test_loss_twin`). Reason: lets a duplicate-masked
   UNSW-NB15 rescoring, a continuous-margin sensitivity and a memorization check of H3's fixed-step protocol be
   computed later without retraining (suggested by the A4 review). Forward passes only; training is unchanged
   (36 harness tests pass, including a new margin/acceptance agreement test). Results seen: none.
2. Execution site: every result-producing run uses the PC (RTX 3060 Ti, torch 2.4.1+cu121), where Gate A reproduces the
   three published cells with difference 0.0 on every metric. The laptop (Quadro P520) fails Gate A (CTU-13 seed 123,
   rate 0.01, cost 8: ASR 0.2113 vs published 0.9287; twin 0.6732 vs 0.9902) although the harness equals the native
   scripts there, so mixing machines would confound results. The laptop runs analyses only. This cross-GPU
   instability is itself reported (it bears on H10). Results seen: Gate A only.

## 2026-12-19, about 4 AM, before any H3, H4 or H11 result exists

3. Stamp-path acceptance added to `run_cell` (`stamp_path_acceptance`: poisoned and twin acceptance when each stamped
   feature moves 0.5, 1.5 and 2.0 of the way from the row's value to the trigger value, then the same projection;
   new `novelty/triggers.py::stamp_scaled`). Forward passes only; no training or analysis change. Reason: the R1 audit
   (novelty/invent/R1/AUDIT.md) found exploratory evidence that the backdoor is a ramp, so B at the training stamp may
   understate the attacker. Exploratory, not a pre-registered hypothesis.
4. `dose.py::_SCALARS` now keeps `train_loss_poisoned`, `test_loss_poisoned`, `test_loss_twin` (added in deviation 1
   but dropped from H3 rows by this filter) and `stamp_path_acceptance`. Without the losses the pre-registered H3
   memorization check (fixed steps at small n_frac) could not be computed.
Both edits were made while only run-store, H9 and H10 jobs had run; none of their rows are affected (they do not pass
through this filter, and the run store was already running with the earlier code in memory).

## 2026-12-19, 8:02 AM: addendum K1 registered before any K1 run
5. novelty/PREREG_ADDENDUM_K1_2026-12-19.md (sha256 87f40513e2f5123a7d39a9b1c1e901ca22c8f1367bd6c4958b685d0d19226743)
   and scripts/n22_k1_knn_replication.py (sha256 89fe87be96c62c15bb108837a772668b25cafc6e8e4ba62a610b8b74457caeea)
   written after the H2 confirmatory result was seen, before any run on the fresh seeds 11, 37, 53, 71, 101. The scorer
   was checked by pointing it at the H2 confirmation seeds, where it reproduces the H2 report (kNN purity mean rho
   0.8051, CI [0.7300, 0.8625]); that check is not evidence for K1. scripts/n20_h2_predictors.py gained --out-dir
   (default unchanged). K1 is queued on the PC ahead of the remaining H3 jobs.

## 2026-12-19, about 08:57 AM: addendum K2 registered before any K2 run
6. novelty/PREREG_ADDENDUM_K2_2026-12-19.md (sha256 e3a48f4a444b46be30bf4f3b87f9d8312c39af0c8f620b19d612cc4a9a6586eb), scripts/n23_k2_dormant.py (sha256 d30530bb3b11bda94981b4093e94ee47802abd2f01f761ef4de9f3e7bb16b930) and the schedule
   code it imports, novelty/invent/F4/clock.py (sha256 41ae4d09aa48f4de449d396bc844500429c6084871bccce9a4fdc46c5603f61b), written after F4's exploratory post hoc finding on
   development seeds, before any K2 run on seeds 2024, 7, 99, 314, 2718. A smoke run on development seed 42 only (to a
   scratch folder) reproduced F4's numbers (C4 attack acceptance 0.0248, stamped-benign acceptance 0.7851, twin 0.0029).

## 2026-12-19, about 12:16 PM: wording error in addendum K1, found after the K1 result
7. PREREG_ADDENDUM_K1 describes kNN purity as the share of ATTACK-class rows among the k nearest training rows. The
   code it names (novelty/alignment.py, KNNIndex) has always computed the share of TARGET-class (benign) rows, k = 25,
   on at most 200,000 sampled training rows. The addendum also says "already defined and computed by" that code, and
   the code, seeds and marks did not change, so the K1 numbers stand. The paper must use the benign-share definition.
   The hashed addendum is left unedited.
8. scripts/n24_k1_rivals_posthoc.py compares K1 with trivial rivals after the fact. Post hoc, not a mark.
9. Time corrections, made 12:28 PM against file times and logs/novelty/queue_runner.log on the PC. Item 5 first said
   "about 8:30 AM" and the results log said K1 finished "about 8:45 AM" and K2 "about 9:10 AM". Those were guesses.
   Records: K1 addendum file 8:01:47 AM, its hash read on the PC at 8:02 AM, k1_run 8:03:00 to 8:05:35 AM, report
   8:05:40 AM. K2 addendum file 8:55:38 AM, k2_run 8:58:01 to 8:58:31 AM. Both files still match the recorded hashes
   on both machines. Both were written before their runs.
10. 01:36 PM, 19 December 2026. H4 on CTU-13 wrote all 260 planned runs, then crashed at 1:06:52 PM in the
   breaker step (robustness diagnostics, no training): scripts/n40_h4_arms.py called harness.poison_matrix with the
   seed and trigger swapped and unpacked two of its three return values. The unit-test stand-in copied the wrong
   signature and hid it. Fixed in both, and tests/novelty/test_h4_breaker_real_harness.py now uses the real harness.
   No run, seed, mark or analysis rule changed; the 260 rows are kept.
11. 03:51 PM, 19 December 2026. The author paused H4 on UNSW-NB15 before it started (queue line commented out). H4-P was
   pre-registered on both datasets, so until it runs H4 is INCOMPLETE: the CTU-13 failure is reported, UNSW-NB15 as not run.
12. 04:34 PM, 19 December 2026. The author allowed ONE repair round beyond the five-loop cap of DECISION_PLAN gate A2 (track F5, exploratory).
   Scope: the two known evasions of constraint peeling (carriers from one traffic type; 8-feature trigger). At most three versions on
   seed 42. Seed 123 has been seen and is no longer a first look; the first look for the repaired method is seeds 789 and 1337, once.
13. 19 December 2026: an F5 run saved checkpoints/novelty/twin_unsw_nb15_full_s123_zscore_e20_cpu.pt (6:00 PM) outside its folder, through the harness's own training path. Left in place; the F5 agent states that no F5 result uses it.
14. 06:32 PM, 19 December 2026: the H3 epochs control on UNSW-NB15 (h3e_unsw) was paused by the supervisor at 222 of 280 runs, so that the PC can run the
   burning test first (author's priority rule). The jobs queued behind it wait too. The run file is resumable; nothing was deleted and no H3 result was read to decide this.
15. 06:49 PM, 19 December 2026: burning draws on the PC stopped after draw 1010, since R1 and R4 already went against the claim; R2 (10 draws) is therefore not measured. H3 epochs on UNSW-NB15 resumed.

16. 19 December 2026, about 8:13 PM: the PC queue's h3L_unsw (descriptive larger grid) was paused a second time, at 7 rows, so that present.py could use the PC. It resumed by itself at about 8:26 PM from its checkpoint. No registered primary is affected.
17. H3, the extra runs after the final report were stopped for good at about 8:51 PM on 19 December 2026 with the author's yes. The final H3 verdict (NOT ESTIMABLE on both datasets) does not use them. Written 09:50 PM.

## D-CIC-SPLIT, declared 2026-12-20, 10:50 PM, before any rerun

What went wrong. Every CIC wide-template run (W4 `c5_cic_all`, `c5_cic_noflags`, and reach-pruned CIC on the server) failed the health gate: twin recall 0.25 to 0.27 against the 0.70 bar. Measured cause, two design artifacts:
1. The 80/20 time cut inside the training day sends everything after Fri 1:39 PM to validation, so DDoS has 0 rows in fit (58,265 in validation).
2. The fixed coin that assigns 5-minute blocks to train or test (`cic_build.py` line 42) put both big PortScan blocks (93,092 and 45,402 rows) in test, so only 99 PortScan rows exist in the whole training day, against 158,640 test carriers. PortScan is 72 percent of test carriers, and a model cannot detect a class it never saw.
Not the cause (measured): labels (identical class counts, 0.03 percent of rows differ), row alignment (32 shared columns agree on 99.85 percent of rows), column groups (an RF ablation on the 46-field table gives the same 0.2758 all-attack recall). UNSW tables are unaffected: no test class is absent from fit.

Declared fix, applied to CIC wide runs only:
- Rerun with `SPLIT=blocks5` (`edit_attack.py`, opt-in; default unchanged, so frozen runs reproduce): validation = every fifth 5-minute block of the training day. DDoS then has 58,265 rows in fit. The config key gains `|split blocks5`, so results never mix.
- Gate and endpoints are computed on test carriers of classes with at least 100 rows in fit ("trained classes"), fixed now. PortScan (99) and Sql Injection (0) are excluded and reported separately as an unseen-class block, not hidden.
- Endpoint arithmetic unchanged: added = accepted minus max(twin, none), with accepted taken among test carriers of trained classes that the model detects before the edit, weighted from `per_class`.
- The frozen-split numbers are kept and reported beside the rerun, labeled gate-failed.
- Rule thresholds unchanged: twin recall at least 0.70, extra false alarms at most 0.02, recall loss at most 0.02; reach-pruned PASS needs added at most 0.05 and twin recall within 0.02 of the all-columns twin, same split.
- Post hoc numbers already computed on the frozen split (trained classes, before this declaration) are EXPLORATORY: W4 rf 1pc c2 acceptance 0.96 to 0.97 against twin and none at most 0.011; reach-pruned added 0.0000 in all 12 cells.
