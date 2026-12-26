# R13, a second unseen recorder for the strength formula: tranalyzer2 0.9.4. Written 2026-12-22, before any tranalyzer2 table is complete and before any model on it

## Why
R11 test 1 (Argus) was PARTIAL: error 0.095, but only 0.034 better than the best simple guess, against a bar of 0.05. All predictions of its 20-input table were 0.67 to 0.68, so that test could hardly tell the formula from a constant.
tranalyzer2 exports several TTL, window, flag and IP ID fields per direction, so the same edits should meet very different m.

## Claim under test, unchanged from R11
pred = reach x (1 - exp(-k z^2)), z = m x mtry / p, k = 28.65. predict.py and fit_known.py are the R11 files, byte for byte. No constant is refitted and no correction is added. The isolation correction failed its check and is not used.

## Known before writing this
From the test-day slice (battery, 3,368 flows): all 21 edits reach tranalyzer2, two recordings of one capture are identical, and which fields each edit moves. From capture 17-2-2015/4: rows pair one to one.
Expected weak points of the formula, from R11 and its follow-up: it was too high for TTL edits whose value lies between attack values (Argus), too high for t2 and w2 on nProbe with 67 inputs, too low for the go-flows CWR edit. No adjustment is made for them.
Not known: m, the predictions, any model.

## Setup, as in R11
UNSW-NB15, 80 captures, day split, 1 percent label-flipped poison, forest of 100 trees, seeds 5309, 3407, 9001, health gate, strict rule. Outcome of a cell: accepted share of all edited test carriers under poison with that edit, minus the same share under label noise, median over seeds. The 0.5 cut is reported beside it.
The A and B lines of one flow are joined into one row. Left out: addresses, ports, MAC, country, organization, clock values, the random initial sequence number, the 64-bit status word, text fields, and the B fields that repeat an A field.
Two tables with the same rows. wide: every remaining field that varies on the training day. narrow: 23 named fields closest in meaning to the 20 Argus inputs, plus the TCP flags (list NARROW in t2_build.py, fixed now).
Twelve edits: t1 t2 tL tA (TTL on packet 1, 2, last, all), w1 wL (window), c2 (CWR), p2 (PSH), sL sA (DSCP), i1 iA (IP ID). The last two are new. They change nearly every record but by a value that does not stand out, so reach alone and a constant should be wrong there.

## Rules
Primary cell: reach on training carriers at least 0.5. The 24 predictions, those of the six R11 rivals, and the hashes of tables and code are frozen before any model.
A cell with reach at most 0.02 must land within 0.02 of zero. A miss is a bug hunt before anything else is read. A primary cell whose gate fails on 2 or 3 seeds is uninformative. If fewer than 60 percent of the primary cells are informative, the test is UNINFORMATIVE.
PASS, all of: (a) mean absolute error over primary cells at most 0.15; (b) lower than every rival, and by at least 0.05 against constant, constant*reach, reach alone and m alone, BOTH over cells and over the five edit families averaged first (TTL, window, flag, DSCP, IP ID), because cells of one family are not independent; (c) the primary predictions span at least 0.20; (d) the one-field edits c2 and sL are weaker in the wide table than in the narrow one on 3 of 3 seeds, with the gate passing on at least 2 seeds in both tables. (b) needs at least one informative cell in each of the five families.
PARTIAL: (a) holds and the error over cells is below that of the constant and of reach alone, but (b), (c) or (d) fails. FAIL: anything else.

## What each result means
PASS: the paper may say that the formula predicted strength on a second recorder it never saw. PARTIAL or FAIL: the paper reports both recorder tests as they came out, keeps the cause test (R11 test 2) as the mechanism, and does not offer the formula as a tool. Either way both tests are reported. No rule changes after results. No third recorder is tried in this paper to improve the verdict.

## Changes after review by two AI reviewers, before any table is complete and before any model
Two A fields that repeat B fields are left out of the wide table. The linear scale is used for the four window sizes, not for window counts. A NARROW field that does not vary on the training day is left out and p is reported. A cell with reach between 0.02 and 0.5 is reported and not judged. All scripts that make edits, labels, tables, models, predictions and the verdict are hashed at the freeze. The judge checks code hashes, run switches and the gate of the cells in (d). Checked and not changed: no reply without its request exists in the two captures tested (0 of 26,439 flows).

## Limits stated in advance
The constant and the rivals were fitted on other recorders but on the same captures and attack flows. tranalyzer2 closes a flow after 182 s without packets, its default, and has no active timeout, unlike the other recorders. The rule asks for no margin over m/p and mtry/p alone, as in R11, and their errors are printed.
One dataset, one model family, the strict rule only. The two tables share rows and edits. The narrow list is ours.

## Amendment, 2026-12-22, 7:35 PM, before any table is complete, any prediction and any model
The first build stopped on a cell with two values. In the untouched tables this happens in 12 cells of 2,059,664 rows, only in the field numHdrs (number of headers in a packet, 10 on side A and 2 on side B), which lists every value when the packets of one flow differ. The larger value is used, for that field only. Any other cell that is not one number still stops the build.
