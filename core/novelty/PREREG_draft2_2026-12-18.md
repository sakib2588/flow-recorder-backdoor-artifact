# Pre-registration: H1 to H5, novelty round, DRAFT 1, 18 December 2026

Status: DRAFT 2 (draft 1 corrected after S2's verified findings, before any run). Becomes binding when committed with the author's yes, BEFORE any run in `results/novelty/`.
Changes after the commit go to `novelty/DEVIATIONS.md` with date, reason and whether any result was seen.
Reviewed by G2 (hostile) before the commit. Plan text: `novelty/PLAN_FABLE_2026-12-18.md`. Contract: `novelty/CONTRACT.md`.

## 0. Common definitions

- Datasets: CTU-13 Neris (TabularBench split, 757 features, 360 constraints) and UNSW-NB15 (current mirror,
  38 features). Target class 0 (benign). Attack flows stamped to be labeled benign.
- Seeds: primary 42, 123, 456, 789, 1337 (published); extra 2024, 7, 99, 314, 2718. "10 seeds" = both sets.
- Twin: the never-poisoned MLP with the same seed, same data subset, same preprocessing, same epochs.
- Evasion component E = ASR of the twin on stamped non-target test rows (clean acceptance).
  Backdoor component B = ASR(poisoned) - ASR(twin), per seed. Attack-effective run: ASR(poisoned) >= 0.8.
- Statistics: no parametric test at n <= 30. Intervals are percentile bootstrap, 10,000 resamples, 95%,
  resampling SEEDS (the independent unit) unless stated. Rank association = Spearman rho with a
  seed-cluster bootstrap CI. Proportions = Clopper-Pearson exact 95% interval. p-values only from
  permutation tests (10,000 permutations), Holm-corrected across the five primary endpoints.
- A pass mark is met only if the point estimate meets it. The CI is always reported next to it.
  Where a CI is part of the pass rule it says so explicitly.

## H1. Budget identity and step-ROC law

Unit: one run of the run store (dataset x seed x rate x cost, detector Spectral r=5 primary; r=1, SPECTRE
secondary). Runs: CTU-13 rates {0.005, 0.01, 0.02, 0.05, 0.1} x costs {1, 2, 4, 8, 16} x 10 seeds;
UNSW-NB15 rates {0.005, 0.01, 0.05, 0.1} x costs {8, 16} x 10 seeds.
Gate H1-0 (implementation check, not a hypothesis): the identity R = m/n_p - FPR n_c/n_p holds in every run to 1e-12,
with m = the number of rows the published rule actually flags (`flag_by_scores`, which computes
ceil(c * (n_p/n) * n) in floating point and flags one row more than ceil(c n_p) in some runs, e.g. 709 vs 708 at
n = 114,445, n_p = 472). The report counts the runs where the two differ. Any failure is a bug, not a finding.
Primary endpoint H1-P: share of attack-effective runs where |R_obs - clip(c - (1-AUC) n_c/n_p, 0, 1)| <= 0.10.
Pass: share >= 0.80 (point), Clopper-Pearson interval reported. Computed per run, NOT on cell means.
Secondary: (a) guarantee R >= ((1+c) - sqrt((c-1)^2 + 4K))/2 holds in 100% of runs whose scores are untied at the cut (the
bound needs a strict ranking there; with ties broken adversarially it fails, e.g. all scores equal, n_p = 100,
n_c = 120, c = 1.5 gives R = 0.30 below the bound 0.436); runs with ties at the cut are counted and reported apart; (b) required multiplier c*(q) for q in {0.5, 0.9, 1.0}; (c) TPR at FPR = n_p/(2 n_c);
(d) comparison predictor: binormal ROC fitted from AUC alone; H1-P is only called informative if the step-ROC
MAE is lower than the binormal MAE (paired seed bootstrap CI of the MAE difference excludes 0);
(e) multiplier sweep c in {1.5, 2, 3, 5} at CTU 0.5%/16 against the published Table S5 values;
(f) vision control (scripts/01) reported separately, predicted to FAIL H1-P (block assumption breaks).

## H2. Class alignment predicts evasion

Statistic a(trigger, dataset, seed) = mean over stamped features j of log p0_j(v_j) - log p1_j(v_j).
Densities: 1-D histograms on the TRAINING split only, 64 bins at pooled training quantiles, plus out-of-range
bins below the minimum and above the maximum, class-proportional add-alpha smoothing: class c gets alpha * n_c / nbar
per bin, alpha = 0.5, nbar = (n_0 + n_1)/2, so a bin with no training row of either class scores exactly 0 (draft 1's
constant alpha scored such bins log((n_1 + alpha K)/(n_0 + alpha K)) < 0 under class imbalance, which would make far
out-of-range stamps look attack-aligned by construction). The out-of-support share of every point is reported.
Sensitivity analyses: KDE with Scott bandwidth, and the constant-alpha rule. v_j = stamped value after projection, per test row;
a is averaged over stamped test rows. Evasion E measured on the TEST split.
Point cloud: CTU-13 and UNSW-NB15 x 10 seeds x costs {1, 2, 4, 8, 16} x 10 stamps: sign {+, -} x
{1, 2, 3, 6 SD} plus the two unsigned stamps feature floor (training minimum) and in-range quantile 0.5 of the attack
class (1,000 points). NetFlow corpora added only if S3's loader passes
its own gate; otherwise excluded and stated.
Primary H2-P1: Spearman rho(a, E) pooled over the cloud. Pass: rho >= 0.7 (point) AND seed-cluster bootstrap CI
lower bound > 0.
Primary H2-P2: leave-one-dataset-out AUROC of a for "E >= 0.8" (saturated). Pass: AUROC >= 0.85 on each held-out
dataset that has both classes. The threshold on a is chosen on the training datasets only.
Secondary: kNN label purity (k = 25, standardized space, training rows) and signed SHAP as competing predictors,
same metrics; H2b: across-seed SD of E vs mean distance to the 25 nearest training rows, Spearman.
Intervention H2-I: on CTU-13 a trigger on top-SHAP features with stamped values chosen so a < 0 (anti-aligned),
built on seed 42's training data and frozen before the other seeds run. Pass: E <= 0.15 on >= 4 of 5 primary seeds,
then the full decomposition with the placebo of scripts/117/133 at rates {0.005, 0.01, 0.05} x 5 seeds.
Fallback (declared now): twin-guided search over signs and features for E <= 0.15, search on seeds 42 and 123,
evaluated on the other three. Results from the fallback are labeled "searched", never "predicted".

## H3. Dose law k / n^alpha

Datasets: UNSW-NB15 first, CTU-13 with the H2-I trigger if H2-I passes. n_frac in {0.01, 0.05, 0.20, 1.00} of the
training block (stratified subset, seeded). k in {0, 2, 5, 10, 20, 50, 100, 200, 500, 1000, 5000}, dropping any k
above 10% of benign rows at that n. Triggers: T1 +6 SD cost 16, T2 +6 SD cost 8, T3 +2 SD cost 8, T4 in-range
quantile trigger (training 0.5 quantile of the attack class on top-SHAP features, cost 8). 10 seeds, twin at
every (n, seed). Primary protocol fixed epochs (20); control fixed gradient steps (equal to 20 epochs at n_frac 1.0)
on T1 and T4 at 5 seeds.
Model: B_run = sigmoid(beta0 + beta1 (log k - alpha log n)), fitted by least squares on per-run B in [0, 1] with
k > 0; alpha CI by seed-cluster bootstrap. alpha is fitted in [-0.5, 1.5] with beta1 >= 0. Reading: CI entirely <= 0.33 count law (a CI dipping below 0
still reads as count law); CI entirely >= 0.67 rate law;
otherwise intermediate; CI wider than 0.5 = "not resolved" (then Gate 3 adds seeds at n_frac 0.05 and 0.20).
Primary H3-P: alpha(T1) CI upper bound < alpha(T4) CI lower bound (the out-of-range trigger is more count-like).

## H4. Bounded inputs baseline

Arms: P0 z-score (published); P1 z-score after robust clip to [median - 6 MAD/0.6745, median + 6 MAD/0.6745] per
feature fitted on training data; P2 quantile transform (1,000 quantiles, uniform output). The clip bound is fitted
on the POISONED training set (the defender does not know which rows are poison); a check reports how far 10%
poison moves it. Triggers T1 to T4, rates {0.005, 0.05}, 10 seeds, twin per arm and seed.
Primary H4-P: under P1, |B(T1) - B(T4)| at equal k: 90% seed-bootstrap CI of the difference inside [-0.05, 0.05]
(equivalence) AND clean macro-F1 loss vs P0 with 90% CI upper bound < 0.005. Macro-F1 loss = twin macro-F1 under P0
minus under P1, per seed. Both conditions must hold at BOTH rates.
Secondary: adaptive attacker who knows the clip (stamps at the clip bound); comparison with the univariate filter
(scripts/113) and the Spectral MAD rule on post-defense B and clean FPR.

## H5. Tran et al. separation condition

S = eps * ||mu_poison - mu_clean||^2 / sigma^2, eps = n_p / n_target, sigma^2 = largest eigenvalue of the clean
activation covariance, on penultimate activations from the run store. Runs: the UNSW-NB15 window cells (0.005, 16),
(0.01, 8), (0.01, 16) x 10 seeds from the run store (30 runs). The paper's "23 of 90" comes from
`results/secondary_adaptive_threshold{,_replication,_batch3}.json` (30 seeds, key rows[].mad["3.0"].recall); those
runs saved no activations, so they cannot be used. Failing run: budget-free MAD-rule (z = 3.0) recall < 0.5, the
paper's label. The fixed-budget label is NOT used: it fails 89 of those 90 runs, so its AUROC would be degenerate.
If the 30 run-store runs hold fewer than 5 failing or 5 passing runs, H5-P is reported as "not testable" and the
window cells are extended to 30 seeds before any S is computed.
Primary H5-P: AUROC of S for failing run >= 0.85, OR Spearman(S, ranking AUC) >= 0.7. Pass needs either point
estimate. Also report Tran's sufficient condition S >= 6 as a classifier (sensitivity, specificity).

## Stop and deviation rules

- A harness rebuild of any published cell that differs from the committed JSON by more than 1e-6 stops all runs.
- No pass mark, density setting, seed list or grid changes after the first result file is written, except via
  DEVIATIONS.md. Every outcome, pass or fail, is reported.
- Exploratory analyses are labeled exploratory in the paper.
