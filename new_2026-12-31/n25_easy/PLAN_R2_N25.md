# Recount of N25: can one kind of header value separate attacks from normal traffic in our nProbe tables?
Written 1:53 AM, January 1, 2027, before any code. Laptop, at most 6 threads. I had already seen the scores of a first version, so this is a recount and not a blind test.

1. **Question and use.** Is the better of two small trees (TTL fields only, TCP window fields only) at 0.97 balanced accuracy or more in every judged class? This decides one limitation paragraph in the paper and nothing else.
2. **Data sheet.** Tables: cleancost_2026-12-24/push/unsw/t.npz (UNSW-NB15), .../push/cic/t.npz (CIC-IDS-2017), genis_train_2026-12-25/out/genis_nprobe.npz (GeNIS), all written by our nProbe from the public captures. TCP rows with at least 2 client packets. UNSW-NB15: 1,403,105 normal rows and 53,599 attack rows in 9 classes. CIC-IDS-2017: 501,357 normal and 238,717 attack rows in 14 classes. GeNIS counts are printed by the script before scoring. The question is about these tables themselves, so they can answer it. They cannot say anything about new attackers: the same hosts and tools stand on both sides of every split.
3. **Controls, all on all three tables, run and passed before the real labels are scored.**
   - Negative: labels permuted over training and test rows together, 20 times per judged class. Mean per class in 0.48 to 0.52, every single score in 0.38 to 0.62.
   - Positive 1: a planted column that equals the label, flipped in 20 percent of rows. Score 0.77 to 0.83.
   - Positive 2: a planted number, normal rows uniform on 0 to 9,999 and attacks on 8,000 to 17,999. Best possible score 0.90, so 0.87 to 0.92.
   - Also run, without a line: the control of the first version (only training labels shuffled), 20 times. If my reading is right its mean is near 0.5 with a wide spread.
4. **Strongest rival.** Every other single field gets the same chance. If other fields do as well, TTL and window are nothing special and the text must say that these attacks are easy in general.
5. **Lines, fixed now.** Splits: 10-minute blocks, half of them at random to training, 5 seeds, median reported. A class is judged if at least 3 seeds leave 200 or more attack rows on both sides. At most 30,000 normal and 10,000 attack rows per side.
   - PASSED: the better of the two trees has a median of at least 0.97 in every judged class of all three tables. The paragraph can stand.
   - DISPROVED: any judged class is under 0.97. The paragraph is rewritten with the measured lowest value, and a class under 0.90 is named.
   - UNTESTED: a control fails. No text.
   - Special: at most half of the judged classes of a table have another single field at 0.97 or more. Else the paragraph also says so.
6. **Hostile read.** (a) "TTL fields" are 12 columns with counts of both directions, not one number: I also report the best single TTL or window column. (b) Capture blocks can leak the same scan to both sides: stated, the claim is about ease in these tables. (c) A tree can win by memorizing values: that is the point of the claim, since the forest can do the same. (d) Attacks of a class may fall on one day with other normal traffic: I also score against normal rows of the same day, reported without a line. (e) Same tables and same tree type as the first version: independent code and splits, not independent data.
