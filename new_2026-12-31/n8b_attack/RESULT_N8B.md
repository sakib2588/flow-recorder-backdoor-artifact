# N8b result: the attack on the IMPOSSIBLE verdicts, December 31, 2026, 10:51 AM (go-flows)
**No wrong IMPOSSIBLE found.** No row that go-flows wrote, or that my own search could make it write, was called impossible.

| Attack | Rows | Solver on writable rows | Solver on rows my search ruled out | Hits |
|---|---|---|---|---|
| A. real connections, 6 to 40 packets, six hard shapes | 4,308 | 4,299 built, 9 undecided | none in this attack | 0 |
| B. near-miss rows, one group moved | 3,000 | 811 built | 2,189 impossible | 0 |
| C. duration at its edge, flag counts redrawn (added later) | 2,000 | 1,516 built, 4 undecided | 335 impossible; 145 my search could not settle (55 built, 90 undecided) | 0 |
| D. near-miss rows passing the simple rules (added later) | 2,000 | 865 built | 1,135 impossible | 0 |

Positive control of my search: 1,000 really written rows, only the row given, 1,000 of 1,000 found and recorded to all 48 cells (mark: 95 percent). Every packet list my search counted as found was recorded with go-flows. B and C were run again on the final code with the same counts.

A reached the time edges: 382 rows with a side gap over 270 s (339 at 300 s or more), 120 rows lasting over 1,620 s, longest 1,799.96 s. 1,367 rows came from split connections.

## How far to trust it
- Writable side is strong (A). The IMPOSSIBLE side is weaker: in B, of 2,189 ruled-out rows 1,534 fail an odd/even rule and 605 simple bounds; 50 needed a search. D answers this, but its hardest row took my search under 800 steps.
- B and D use moderate values (TTL, length, window in ranges of a few hundred). Near-miss rows with windows up to 65,535 were not tried.
- C redrew flag counts and the solver called none impossible, so no flag-based IMPOSSIBLE was tested here.
- Built packet lists were not recorded again, so this test says nothing on wrong BUILT.
- go-flows only. nProbe not attacked.

## Review of exact.py (N8)
No way found for it to pass by construction.
- Dropping split connections changed nothing: in all five families (joint, length, window, flags, ttl) no row was written only by a split part.
- None of the 10,125 unwritable forged rows of joint, length, window and ttl was written by any part.
- Strength, to say in the paper if N8 is cited: 4,321 of those 10,125 break a one-line rule (min <= mean <= max, mean times count whole, octets, spread without range); 5,804 do not. The 4,000 rows of exact_flags2.py were not re-checked.

## Notes
- Solver: byte copy in snap/, 21 of 21 files match FREEZE_1.md5, as does auto/. auto/, n7_fresh/, n8_exact/ and the paper were not written by me.
- B, C and D switch off, in memory, the step that shortens the explanation after an IMPOSSIBLE (_find_mus). The verdict is fixed before it runs.
- The pilot found two faults in my search, not the solver: a wrong time condition (93 of 1,000 real rows rejected) and, later, no 40-byte minimum length. Both fixed.
- Files: fuzz.py, mysearch.py, near.py, edges.py, hard.py, classify.py, review_n8.py, their .json results, MD5_N8B. Captures in work/ (116 MB).

## Correction, 12:01 PM: the BUILT answers, now recorded
"4,299 built" above counts the solver's answers, not replays. All BUILT packet lists were recorded on the PC (built.json):
- A: 4,299 built, 4,246 write the row. **53 do not**: the recorder split each into two records. All 53 are among 220 answers where the solver placed packets past a learned time limit and still said BUILT.
- B, C, D: 811, 1,571 and 865 built, all write the row.
The rows of A are real, so they are writable; the solver failed to place their packets and should have answered undecided or placed them differently. The finding about IMPOSSIBLE is unchanged.
