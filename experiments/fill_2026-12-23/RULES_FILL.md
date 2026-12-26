# Filling the gaps two blind graders named. Written before any result, December 23, 2026
Approval by the author: December 23, about 10:30 PM ("ya"), for the tranalyzer2 recordings, the missing CIC-IDS-2017 and TTL defense tests, and the TTL split. All on the home PC, no cost. No new trigger, no new recorder, no install.

## A. The 21 edits through tranalyzer2 (recording only)
Same slice, same 3,368 edited flows and same edited captures as the reach figure. tranalyzer2 0.9.4 with the fields and settings of the R13 study. The unedited capture is recorded twice and must match.
Known before: on December 22 a first look said that all 21 edits reach it. This run gives the exact counts and is a MEASUREMENT, not a test.
## B. The made-up capture through tranalyzer2 (recording only, two recordings)
Same capture as RULES_KNOWN (md5 of known.pcap in FROZEN.md5) and the same words RIGHT, WRONG, FLAKY, MISSING, counted in kinds.
- B1. ipMinTTL and ipMaxTTL of side A use all client packets, packet 1 included (kinds A and B). GUESS right 90 percent.
- B2. tcpMaxWinSz of side A uses all client packets (kind A). GUESS right 75 percent.
- B3. tcpMinWinSz of side A uses all client packets (kind A). GUESS right 65 percent.
## C. Defense cells that say "not run"
Frozen scripts compare_defenses.py, bachl_prune.py and severi_defense.py, unchanged, random forest, seeds 5521, 3989, 8191, dose 1 percent, both alarm rules, health gate as in the paper.
- C1. CIC-IDS-2017, nProbe 73 fields, CWR on packet 2, scored on the flows whose record carries it: the list of Abbasi et al., the list of ElShehaby and Matrawy (both our mapping made for UNSW-NB15), and the reach list without the flag edits (17 fields, as measured on UNSW-NB15).
- C2. UNSW-NB15, nProbe 73 fields, TTL on packet 2: reach list, reach list without the TTL edits, both published lists, pruning of Bachl et al., clustering of Severi et al., isolation forest.
- C3. UNSW-NB15, go-flows, TTL on packet 1 (the published trigger of Bachl et al.): removing the 7 TTL fields, pruning of Bachl et al., clustering of Severi et al., isolation forest. The other lists were made for nProbe fields and are not mapped here.
Words per cell and alarm rule. REMOVES: residual at most 0.10 and at most a quarter of the undefended value of the same seed, on all three seeds, gate passing on all three. LEAVES: at least half of the undefended value on all three seeds. Else PARTLY. A cell whose undefended value is below 0.10 on a seed is UNREADABLE.
Guard: the undefended C1 cells must repeat the stored ones (r10/cmp_cic.jsonl) within 0.02, or C1 stops.
Predictions. C1: all three lists LEAVE (80 percent), because none holds the flag fields. C2: reach list and both published lists REMOVE at the strict rule (85), the list without the TTL edits LEAVES (85), Bachl REMOVES at the strict rule (60), Severi REMOVES (60), isolation forest not REMOVES (60). C3: removing the TTL fields REMOVES (90), Bachl REMOVES at the strict rule (60), Severi REMOVES (60), isolation forest not REMOVES (60).
The gate at the cut of 0.5 may fail for the field lists on UNSW-NB15, as it does in the paper for the other edits.
## D. Do the shares on the doubled captures mix two groups?
The stored cell: random forest, trigger typed into the table, dose 1 percent, cut 0.5, seeds 5309, 3407, 9001, UNSW-NB15 as published, nProbe 44 fields. Train it again with the same code and split the 67,478 test attacks by the pair of minimum and maximum TTL before any edit.
Guard: the total shares must repeat the stored ones within 0.001, or D stops. MIXED: some group with at least a tenth of the flows lies 0.25 or more from the total on all three seeds. EVEN: every such group lies within 0.10 on all three. Else PARTLY. Prediction: MIXED (85).
## Reporting
Every cell goes into the paper or its supplement, whatever it says. Nothing is rerun because its result is unwelcome. A crash is logged in DEPARTURES.md.
