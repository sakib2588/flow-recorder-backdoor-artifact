# How the gap between typed and edited triggers varies over traffic and classes, C4. Written December 25, 2026, before any interval was computed
Approval by the author: "Ya", about 3:00 PM, to "that analysis on the saved C4 scores". No training, no new traffic, laptop, one thread.

## Why
A blind judge (technical depth, 2:50 PM): "The reported spread is not a measure of uncertainty". Ranges over seeds share traffic and test flows. Asked for: resample blocks of traffic, and shares averaged over classes, at both thresholds.

## Data
The per-flow scores of scores_2026-12-25/out (random forest, 1 percent typed poison, seeds 3407, 5309, 9001), joined to the start time and class of each test attack from the table that made them. The join is accepted only if the class of every flow agrees, in order. Four tables: unsw_one_copy, cic_nprobe, unsw_goflows, cic_goflows.

## Measure
Gap = share of typed attacks accepted minus share of the same attacks with packet 1 edited accepted, in one model.
- Thresholds: 0.5, and the 99th percentile of the validation benign scores (strict), as in judge_scores.py. A flow passes if its score is not above the threshold.
- POOLED: over all scored attacks. CLASS MEAN: the gap of each class with at least 100 scored attacks, averaged with equal weight.
- Interval: block bootstrap. Flows are grouped in blocks of five minutes of start time, whole blocks are drawn with replacement, 5,000 draws, random seed 20261225, 2.5th to 97.5th percentile. In a draw the class mean runs over the classes present. Repeated with blocks of 30 minutes, reported beside it, no word.
- The number of blocks and the number of blocks of the largest class are reported. The draw stays inside two public test days, so it says nothing about other networks.

## Words, one reading, for the two nProbe tables
- At 0.5: STANDS if the lower end of the five-minute interval is at least 0.50 on all three seeds. At the strict threshold: STANDS if it is above 0.05 on all three seeds. Else DOES NOT STAND. Pooled and class mean each get a word, so eight words.
- go-flows tables, control: AGREE if both ends lie within 0.05 of zero on all three seeds, else DISAGREE. Eight words.

## Known before
Pooled gaps, and per class: at 0.5 the typed share is at least 0.997 in every class except port scans on CIC-IDS-2017 (0.525 on two seeds). At the strict threshold the class ranges of the table in Section S2: nine UNSW-NB15 classes 0.167 to 0.772, on CIC-IDS-2017 four denial-of-service classes 0.166 to 0.355, the others near zero, and port scans pass more often when edited than when typed. So the point values are nearly known. The intervals are not.

## Forecast
UNSW-NB15: four words STAND, 95 percent. CIC-IDS-2017 at 0.5: both STAND, 90 percent. At the strict threshold: pooled STANDS 80 percent, class mean STANDS 55 percent. go-flows AGREE in at least seven of eight, 75 percent.

## What each outcome does to the paper
All 16 words and intervals go into Section S2, one sentence into Section 4.1, whatever they say. A word DOES NOT STAND also goes into Limitations and Table 9.

## Amendment 1, about 3:03 PM, before any result
The first start stopped at the unit check: the tables store milliseconds. Time is divided by 1000. Nothing else changed.
