# N8d: nProbe rows that pass the easy checks, and what probing adds
Written December 31, 2026, before any verdict of this test. Laptop, 3 workers. nProbe is not run again: the recorded lists of N8 are used (n8_exact/work/np_*.json).

**Why.** Most unwritable nProbe rows of N8 break a check that anyone can do by hand (CHECK_R2_2026-12-31.md).

**Rows.** For each family and each pair of packet counts, every combination of the cell values that nProbe wrote there. Kept: rows that pass all easy checks of tier 1 and tier 2 (function easy). This is every such row, not a sample.
**Known before this plan (count only, no solver, no by-name rows):** rows kept 215 TTL, 1,334 length, 600 window, 3,168 flags, 893 joint. Not writable among them: 60, 424, 237, 0, 312, together 1,033. Many were already asked in N8, so this is mostly a census of the hard part of N8 and not a fresh sample. The number of new rows is reported.

**Three judges on the same rows.**
1. Easy checks: say yes to all rows here by design. They were chosen after seeing N8 rows.
2. By-name checker: the best possible checker that trusts the column names. It says yes exactly if a recorder that reads every packet for every field would write the row for some list of the family. It knows the arithmetic perfectly and never saw nProbe.
3. Frozen solver with the learned rules: ask() of the unchanged exact_np.py.
The solver is also asked about every by-name row, inside the kept rows or not.
**Truth.** The row is in the complete set that nProbe wrote. Same argument as in N8: field values of a family are neighbors, and least and greatest are in the row. A cell mixing 0 (no value) with real values at one pair of counts would break it; there is none in the TTL and joint families.

**Marks.** Solver: no wrong verdict, undecided at most 5 percent. By-name checker: no mark, its errors are the added value of probing.
**Forecast (guess).** The by-name checker is perfect in length, window and flags, and wrong mainly in TTL and joint, because nProbe skips the TTL of the first packet. If it is right nearly everywhere, probing adds little on these columns, and that will be said.
**Limits.** At most 5 packets, 17 columns, no time, one build, small values.
