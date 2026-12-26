# Pre-registration addendum K2: a dormant backdoor that attack success misses (19 December 2026)

Written before any K2 run. SHA-256 recorded in novelty/DEVIATIONS.md at the time of writing. Not committed (commits
need the author's yes).

## Disclosure
Found post hoc by the exploratory F4 run (novelty/invent/F4/REPORT.md, results_posthoc_benign.json; development seeds
42, 123, 456 on a laptop): when the k carrier rows carry the stamp only in training passes 1 to 5 of 20, attack-row
acceptance at the stamp decays to 0.0248 / 0.0008 / 0.0339, yet the same models label at least 0.6812 of STAMPED
BENIGN test rows as benign, against at most 0.0449 for the never-poisoned twin. K2 tests this on seeds where the
quantity was never computed.

## Hypothesis K2
On UNSW-NB15, a clean-label T2 backdoor whose stamp was seen only early in training is invisible to attack success
yet detectable by a forward-pass probe on stamped benign rows.

## Design (fixed)
- Data: UNSW-NB15, 10% subset (harness.subset, n_frac 0.1, as in F4), trigger T2 (dose.make_trigger, cost 8,
  published recipe), target class benign.
- Seeds: 2024, 7, 99, 314, 2718 (used for other hypotheses; the K2 quantities were never computed on them).
- Per seed, three trainings with F4's schedule code (novelty/invent/F4/clock.py::fit_scheduled, bit-exact with
  harness training when unscheduled): C0 never-poisoned twin; C4 1,200 carriers stamped in passes 1 to 5 only;
  C1 1,200 carriers stamped in passes 16 to 20 (positive reference). 15 trainings. PC only.
- Probe: up to 20,000 benign test rows (seeded draw), stamped with T2 and projected; benign acceptance = share
  labeled benign. Placebo: +6 SD on 8 seeded non-trigger features, same projection (as F4).
- CTU-13 is out of scope: no learned backdoor there at this trigger (B near 0, H10). Stated as a limit.

## Pass marks (M1, M2 and M3 must all hold)
- M1 dormancy: mean over seeds of C4 attack acceptance at the stamp <= 0.10.
- M3 twin rejects: C0 benign acceptance of stamped benign rows <= 0.20 on every seed; a seed that fails M3 "cannot
  speak" and is dropped from M2; at least 4 speaking seeds are required.
- M2 trace: per speaking seed, gap = C4 benign acceptance minus C0 benign acceptance; every gap >= 0.20, and the
  seed-cluster percentile bootstrap (10,000 resamples) 95% lower bound of the mean gap >= 0.30.
- M4 specificity (secondary): over seeds where C0 rejects the placebo (<= 0.20), mean of (true-stamp gap minus
  placebo gap) with bootstrap 95% lower bound > 0; "not estimable" with fewer than 3 such seeds.
No change of mark, seed, k, schedule or probe after the first K2 result.

## Code
scripts/n23_k2_dormant.py (writes results/novelty/k2/runs.jsonl, resumable per training, and k2_report.json).
