# The main comparison with every score saved, C4. Written December 25, 2026, before any forest of this run was trained
Approval by the author: "Ya go beast mode", about 10:23 AM, to the question about the 36 forests on the PC. No new traffic, no money, nothing written to the PC's disks.

## Why
C3 (10:00 AM) asked whether the gap between typed and edited triggers hangs on our two thresholds. The main runs stored counts at two thresholds and per class, and no score per flow.

## Runs
Random forest, 1 percent poison, code of pair.py (December 24) with the same data, splits, seeds, poison draws and forest settings. Four tables: unsw_one_copy and unsw_goflows (split by time), cic_nprobe and cic_goflows (5-minute blocks). Seeds 3407, 5309, 9001, those of the main result. Poison: none (clean model), label noise, typed. 36 forests. This repeats old models. It is no new evidence about seeds or traffic.
Saved: the score of every test attack (unedited, typed, packet 1 edited), every benign test flow and every benign validation flow, with the class.

## Known before
- Accepted shares at 0.5 and at the strict threshold, also per class (read at about 10:26 AM today, before these rules). At the strict threshold 0.397 to 0.446 of the typed attacks pass on UNSW-NB15 and 0.164 to 0.262 on CIC-IDS-2017, at most 0.0022 of those with packet 1 edited.
- On UNSW-NB15 the nProbe record of an attack with packet 1 edited is the unedited one. So that half needs no measurement.
- Most benign flows share the score zero, and the strict threshold of the forest is zero or close to it. From this I expect an AUC of the typed attacks near 0.8 on UNSW-NB15 and near 0.9 on CIC-IDS-2017, against more than 0.99 for the edited ones.

## Guard
Accepted counts at both thresholds for unedited, typed and packet 1 must equal the stored rows within 2 flows for the clean and the typed model, and for the label-noise model within the number of flows that score exactly 0.5 (the tolerance found on December 24). A table that fails is not read until the cause is known.

## Measure and words, one reading
AUC of test attacks against the same benign test flows, ties count one half, in the model with typed poison.
- nProbe table: GAP HOLDS WITHOUT A THRESHOLD if AUC(packet 1 edited) minus AUC(typed) is at least 0.05 on all three seeds. If it is below 0.05 on any seed: GAP DEPENDS ON THE THRESHOLD.
- go-flows table: BEHAVES AS SAID if the two AUCs differ by at most 0.05 on all three seeds.
- The line of 0.05 is the one that the run of December 24 used for "the two tests agree".
Beside it, no word: the same AUCs for the clean and the label-noise model, and the accepted share of typed and edited attacks at thresholds that give at most 0.0001, 0.001, 0.01 and 0.05 false alarms on the benign test flows.

## What each outcome does to the paper
All of it goes into Section S2, one sentence into Section 4.1, and the limitation that no score was stored goes away. If a gap depends on the threshold, Section 4.1 and the abstract say at which thresholds it holds.

## Forecast
UNSW-NB15 holds 97 percent, CIC-IDS-2017 holds 85 percent, both go-flows tables as said 97 percent.
