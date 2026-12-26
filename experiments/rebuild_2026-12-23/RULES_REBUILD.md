# Clean rebuild of the main UNSW-NB15 numbers from the raw captures. December 23, 2026
Approval by the author: December 23, about 3:10 PM. Written before any recording of this rebuild.
**Question.** Does the unchanged code, started in an empty folder on the 80 raw captures, give the tables and the numbers of the paper again?
**Steps.** (1) Record all 80 captures again, three times each: go-flows (untouched, TTL packet 1, TTL packet 2), nProbe 46 fields (the same three), nProbe 73 fields (untouched, window packet 1, CWR packet 2). (2) Build the three tables from those recordings only. (3) Train random forest and LightGBM on the rebuilt tables with the paper's seeds. No old intermediate file is read. Old results are opened only by the two comparison scripts.
**Not rebuilt, and said so in the paper if it is mentioned there.** The programs themselves (go-flows and nProbe are the same binaries, checksums in the log). The packets of CIC-IDS-2017, NFStream, the perceptron, the defenses and the hop runs. So this is a rebuild of the UNSW-NB15 half of the main claim by the same person on the same computer, no independent replication.
**Code.** 14 files copied from the project folder without a change, checksums in FROZEN.md5. New: record.sh (calls them), compare_tables.py and compare_numbers.py (12 checks).
**Words for tables.** IDENTICAL: every array equal. NEAR: labels, split, columns and carriers equal and at most 0.1 percent of the rows differ. DIFFERENT otherwise.
**Words for numbers.** Added acceptance per seed at the strict rule and at the 0.5 cut, stored against rebuilt. SAME: largest difference up to 0.001. CLOSE: up to 0.02. DIFFERENT above.
**The numbers.** go-flows p1 (0.964, 0.958, 0.976), nProbe 46 p1 (0 in all three) and p2 (0.427, 0.460, 0.413), nProbe 73 window p1 and CWR p2, and CWR p2 without the three flag fields, seeds 5309, 3407, 9001, with 6143 and 8837 for the 73-field table. LightGBM on the same cells with three seeds.
**Verdict.** REBUILT: no table DIFFERENT and all numbers SAME. REBUILT WITH DIFFERENCES: no number DIFFERENT. NOT REBUILT otherwise.
**If something fails.** A script that needs a change is changed in a copy, the change is written here as a departure, and the first failure stays in the log.
**My forecast (GUESS).** Tables IDENTICAL or NEAR 85 percent, verdict REBUILT 75 percent.
