# N9: auditing a public flow table that comes without packets
Written December 31, 2026, before any verdict on these tables.

## Question
Four public NetFlow tables (NF-UNSW-NB15-v2, NF-ToN-IoT-v2, NF-BoT-IoT-v2, NF-CSE-CIC-IDS2018-v2) were made with some nProbe build by another group and are used without packets. Can the frozen rules say which rows, and which rows changed by published trigger recipes, no packets can write?
Seen before: the count of one-packet flows with both TTL fields at 0 (Section S12 of the supplement). It showed that three of the four tables skip packet 1. No solver has read these tables.

## Rows
The samples on disk. TCP rows of 2 to 200 packets with at least one client packet, 1,000 a table, by MD5 of the line number and table name.
Columns: the 13 learned nProbe columns that these tables have (bytes and packets of both sides, three flag fields, least and greatest TTL, longest and shortest packet, greatest window of both sides). No time column.

## Step 1. Do the rules hold there?
Share of the real rows called impossible, a table each. RULES HOLD if at most 1 percent. If not, the table is reported as made by a build with other rules and gets no Step 2. The blocking columns are named.
Weak spot, said now: a row called built is not proven, since that build is not ours. The check of power is Step 2 and the control.

## Control
The same rows with each of the 13 columns shuffled on its own among rows of equal packet counts (both sides). Share impossible. If it is under 20 percent the audit has little power and is reported so.

## Step 2. Published recipes, on tables where the rules hold
Recipes are applied to a table they were not all made for, so this tests the recipe and not the study.
- Hoyheim et al. 2026: greatest TTL 66; greatest 66 and least 61.
- Fixed step: k columns plus 5 standard deviations (Tusar et al. 2026, k = 8). - Fixed value: k columns set to mean plus 5 (Alsharari et al. 2026, k = 3), plus 3 (Alswaiedi et al. 2026, k = 6) or plus 10 standard deviations (Nassiri et al. 2026, k not said, 3 used here).
- Greatest value: k columns set to the greatest value of the table (Ma et al. 2025, k = 3).
The studies rarely name their columns, so the k columns are drawn at random, 10 draws a recipe, 100 rows a draw.
Two readings: as printed (values as they come), and GENEROUS: rounded to whole numbers and clipped to the range of the field. Only the generous one is the result.
Reported: share built, impossible, undecided, and the blocking columns.
No pass mark. Forecast (guess): rules hold on BoT, CSE and ToN 0.6; fixed recipes impossible in over 80 percent of rows 0.7.
