# The two-forest vote against the two larger edits, and at an equal false-alarm budget
Written 1:43 AM, December 23, 2026, before any vote score of a larger edit was computed. Asked for by the C3 session. No new training.
KNOWN before: the single forests' results (bigedit out/VERDICT_T1.txt). Both the full forest and the 22-field forest accept most of these edits, so I EXPECT THE VOTE TO FAIL.
A. Data: bigedit scores, edits T2 (TTL 100) and A2 (copied packet), seeds 5521, 3989, 8191. Vote = larger score of big_all and big_list. Added as in PREREG_VOTE.md.
   Words, same as T1: HOLDS if added is at most 0.10 on every seed at 0, 0.05, 0.1, 0.2 and 0.3. FAILS if added is at least 0.50 on every seed at 0 or 0.1. Else PARTIAL. 0.5 is printed only.
B. Equal budget: for the 3 cells of PREREG_VOTE.md and the second CIC split, the vote's one cut is the lowest one with at most 1 percent false alarms on the validation benign flows, for each poisoned pair. Printed: cut, added, recall loss and test false alarms. PASS per cell as in PREREG_VOTE.md.
Both parts go into the paper whatever they show.

AMENDMENT after part A, before any part B number: the script stopped because the full-forest files hold one more edit (s_t2) than the reduced ones. It now compares the shared fields only. No rule changed. Old hashes stay in FROZEN_BIG.sha256.
