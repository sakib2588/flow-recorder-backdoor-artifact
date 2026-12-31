# N9 result, December 31, 2026: four public tables, no packets
56,000 rows judged. Laptop and server gave the same verdict on 1,400 of 1,400 rows judged on both.

**Do the rules hold (mark: at most 1 percent of real rows impossible)?** BoT-IoT 0 of 1,000, CSE-CIC-IDS2018 0 of 1,000, ToN-IoT 9 of 1,000: yes. NF-UNSW-NB15-v2 29 of 1,000: no. 25 of the 29 fail on the least TTL and the packet counts, the column where that table was already known to differ (Section S12). So its build follows another TTL rule, and its recipe rows below are not a result.
**Power (mark: at least 20 percent of shuffled rows impossible).** CSE 610 of 899, ToN 489 of 941 rows: met. BoT 64 of 995: NOT met, so "0 of 1,000" says little there. Counts are in the table.
**Published recipes, generous reading.** Raised maximum TTL (66): impossible in 91.8 percent of CSE rows, 81.0 of BoT, 39.7 of ToN. Two values (66 and 61): 1.2 percent of CSE rows, 81.0 of BoT, 37.6 of ToN. The verdict depends on the row and table, not only on the trigger.
Recipes that set 3 to 8 columns to a fixed or shifted value: packets were built for 0 to 11.8 percent of the rows. The others were impossible or asked for more than 200 packets, which we do not judge.
**Forecast check.** "Fixed recipes impossible in over 80 percent" was wrong: 0 to 73.7 percent, as many rows leave the packet bound.

## To be said with it
- A row called built is not proven: these builds are not ours and nothing was replayed.
- 13 columns, no time, rows of 2 to 200 packets, samples on disk. The recipes were made for other tables, and their columns were drawn at random because the studies do not name them.
- The first run was stopped by my 580 second limit before saving. split9.py judges the same rows with the same calls and saves as it goes.

| Table | Rows | Built | Impossible | Undecided | Over 200 packets |
|---|---|---|---|---|---|
| NF-BoT-IoT-v2 | real rows | 1000 | 0 | 0 | 0 |
| NF-BoT-IoT-v2 | shuffled | 931 | 64 | 0 | 0 |
| NF-BoT-IoT-v2 | greatest TTL 66 | 190 | 810 | 0 | 0 |
| NF-BoT-IoT-v2 | greatest 66, least 61 | 190 | 810 | 0 | 0 |
| NF-BoT-IoT-v2 | step +5 sd, 8 columns | 0 | 200 | 0 | 800 |
| NF-BoT-IoT-v2 | value +5 sd, 3 columns | 0 | 400 | 0 | 600 |
| NF-BoT-IoT-v2 | value +3 sd, 6 columns | 0 | 500 | 0 | 500 |
| NF-BoT-IoT-v2 | value +10 sd, 3 columns | 0 | 600 | 0 | 400 |
| NF-BoT-IoT-v2 | greatest value, 3 columns | 0 | 500 | 0 | 500 |
| NF-CSE-CIC-IDS2018-v2 | real rows | 1000 | 0 | 0 | 0 |
| NF-CSE-CIC-IDS2018-v2 | shuffled | 289 | 610 | 0 | 0 |
| NF-CSE-CIC-IDS2018-v2 | greatest TTL 66 | 82 | 918 | 0 | 0 |
| NF-CSE-CIC-IDS2018-v2 | greatest 66, least 61 | 988 | 12 | 0 | 0 |
| NF-CSE-CIC-IDS2018-v2 | step +5 sd, 8 columns | 0 | 200 | 0 | 800 |
| NF-CSE-CIC-IDS2018-v2 | value +5 sd, 3 columns | 63 | 737 | 0 | 200 |
| NF-CSE-CIC-IDS2018-v2 | value +3 sd, 6 columns | 0 | 0 | 0 | 1000 |
| NF-CSE-CIC-IDS2018-v2 | value +10 sd, 3 columns | 0 | 600 | 0 | 400 |
| NF-CSE-CIC-IDS2018-v2 | greatest value, 3 columns | 118 | 382 | 0 | 500 |
| NF-ToN-IoT-v2 | real rows | 991 | 9 | 0 | 0 |
| NF-ToN-IoT-v2 | shuffled | 452 | 489 | 0 | 0 |
| NF-ToN-IoT-v2 | greatest TTL 66 | 603 | 397 | 0 | 0 |
| NF-ToN-IoT-v2 | greatest 66, least 61 | 624 | 376 | 0 | 0 |
| NF-ToN-IoT-v2 | step +5 sd, 8 columns | 0 | 200 | 0 | 800 |
| NF-ToN-IoT-v2 | value +5 sd, 3 columns | 25 | 475 | 0 | 500 |
| NF-ToN-IoT-v2 | value +3 sd, 6 columns | 0 | 300 | 0 | 700 |
| NF-ToN-IoT-v2 | value +10 sd, 3 columns | 0 | 300 | 0 | 700 |
| NF-ToN-IoT-v2 | greatest value, 3 columns | 0 | 600 | 0 | 400 |
| NF-UNSW-NB15-v2 | real rows | 971 | 29 | 0 | 0 |
| NF-UNSW-NB15-v2 | shuffled | 894 | 45 | 0 | 0 |
| NF-UNSW-NB15-v2 | greatest TTL 66 | 943 | 57 | 0 | 0 |
| NF-UNSW-NB15-v2 | greatest 66, least 61 | 969 | 31 | 0 | 0 |
| NF-UNSW-NB15-v2 | step +5 sd, 8 columns | 0 | 200 | 0 | 800 |
| NF-UNSW-NB15-v2 | value +5 sd, 3 columns | 2 | 398 | 0 | 600 |
| NF-UNSW-NB15-v2 | value +3 sd, 6 columns | 0 | 300 | 0 | 700 |
| NF-UNSW-NB15-v2 | value +10 sd, 3 columns | 0 | 500 | 0 | 500 |
| NF-UNSW-NB15-v2 | greatest value, 3 columns | 0 | 400 | 0 | 600 |
