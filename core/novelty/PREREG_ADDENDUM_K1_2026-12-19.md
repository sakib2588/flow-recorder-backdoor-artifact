# Pre-registration addendum K1: kNN purity predicts evasion before poisoning (19 December 2026)

Written before any run on the seeds named below. Its SHA-256 is recorded in novelty/DEVIATIONS.md at the time of
writing. Not committed (commits need the author's yes); the hash and the PC timestamp are the record.

## Why this addendum exists (disclosure)
In the confirmatory H2 run (results/novelty_pc/h2/h2_report.json), the pre-registered competitor "kNN purity" (share of
attack-class rows among the k nearest training rows of the stamped point, already defined and computed by
novelty/alignment.py and scripts/n20_h2_predictors.py) gave within-unit Spearman rho with the twin's acceptance E of
0.6443 to 0.6984 on CTU-13 and 0.8593 to 0.9250 on UNSW-NB15 (mean 0.8051, CI [0.7300, 0.8625]). That was seen
before this addendum, so those seeds cannot confirm it. K1 tests it on seeds never used anywhere in this project.

## Hypothesis K1
Before any poisoning, the kNN purity of a stamped point predicts, within a dataset and seed, how often a clean model
will accept the stamped attack flows (E). Same trigger grid, same kNN definition and parameters (k, query cap,
training cap) as the H2 run, unchanged code path (scripts/n20_h2_predictors.py with --out-dir; SHAP competitors off).

## Seeds and runs
Fresh seeds 11, 37, 53, 71, 101 (absent from src/config.py seed lists, every result file under results/, and the
novelty pre-registration). Both datasets, model-free (mf) trigger cloud only, 50 triggers per seed: 10 units, 500
points. One never-poisoned twin per seed and dataset (10 trainings). Runs on the PC only.

## Pass marks (all must hold)
1. Pooled: mean within-unit Spearman rho (Fisher z) >= 0.60 AND unit-cluster bootstrap 95% CI lower bound >= 0.40,
   10,000 resamples, over the 10 fresh units.
2. Robustness, per dataset (author's rule: nothing that works one way and breaks another): the mean rho over that
   dataset's 5 units >= 0.50 on CTU-13 AND on UNSW-NB15, and no single unit below 0.30.
3. It beats the pre-registered H2 measure: unit-cluster 95% CI of mean (|rho_kNN| minus |rho_alignment|) above 0.
If any mark fails, K1 is reported as failed. No change of mark, seed list, k or grid after the first K1 result.

## Analysis code
scripts/n22_k1_knn_replication.py, using novelty/alignment.py::p1_block (same Fisher-z mean and unit-cluster
bootstrap as H2-P1) with seeds set to the fresh list.
