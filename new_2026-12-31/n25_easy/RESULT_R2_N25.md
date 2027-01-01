# Result of the recount, January 1, 2027. Plan and script frozen before any scoring (FREEZE.md5).
**Controls: PASSED on all three tables.** Permuted labels: class means 0.495 to 0.502, single scores 0.468 to 0.520. Planted column with 20 percent flips: 0.791 to 0.820 (expected 0.80). Planted number: 0.893 to 0.906 (best possible 0.90).
The control of the first version (only training labels shuffled) gives class means of 0.43 to 0.61 with single scores from 0.013 to 0.980, except for TTL on GeNIS, where it stays at 0.49 to 0.51. So that control swings by design and says nothing against that version.

**Claim "at least 0.97 in every judged class": DISPROVED.** Median balanced accuracy of the better of the two trees, lowest class per table: UNSW-NB15 1.000 (6 classes), CIC-IDS-2017 0.921 (7 classes; DoS Slowhttptest 0.921, Bot 0.953, the other five at least 0.99), GeNIS 0.992 (3 classes).
No class is under 0.90. On GeNIS the TTL alone gives 0.51 and the window does the work.
**TTL and window are not special.** In 15 of 16 judged classes another single field also reaches 0.97: all 6 of UNSW-NB15, 6 of 7 of CIC-IDS-2017, all 3 of GeNIS. Often it is a packet size or a byte count. The attacks in these tables are easy in general.

Not judged, too few rows under my splits: Analysis, Backdoor, Worms; DoS GoldenEye, PortScan, Heartbleed, Infiltration, the three web attacks; and three GeNIS classes. The split of the first version judged 19 classes, mine 16.
Against normal rows of the same day (no line): CIC-IDS-2017 better tree 0.919 to 1.000, UNSW-NB15 1.000. On GeNIS there were too few normal rows on those days.
Limits: same tables and same tree type as the first version, and I knew its scores. The other fields were compared by their test scores, so the best of 47 is slightly flattered. Nothing here speaks about new attackers.
Section 20 items: all six met.
