# N22 result: z3 with a better encoding is enough on go-flows (December 31, 2026)
Same 300 rows, 300 seconds a row, same desktop computer and six rows at a time as N14. Encoding frozen before the run (FREEZE_N22.md5). Ours was not run again.
| | z3, N14 encoding | z3, N22 encoding | our solver (N14) |
|---|---|---|---|
| 150 real rows built | 75 | **145** | 150 |
| 2-10, 11-25, 26-50, 51-100, 101-200 packets, of 30 each | 30, 30, 12, 3, 0 | 30, 30, 30, 28, 27 | 30 each |
| 119 changed rows that ours calls impossible, confirmed | 109 | 111 | |
| 31 changed rows that ours builds, also built | 13 | 27 | |
| verdicts that contradict ours | 0 | 0 | |
| built lists written again by go-flows in all 38 columns | 88 of 88 | 172 of 172 | 181 of 181 |
Left open: 5 real and 12 changed rows. Two rows that N14 had built are open now.
Time on built real rows: z3 median 8.6 seconds, most 250.4. Ours, all 150: median 0.007, most 0.07.
Without the five test rows that share their cells with a trial row: 141 of 146 real rows, so the outcome is the same.
**Level written before the run: at least 120 of 150 means a general solver is enough and the claim that ours is needed is taken out. Reached.** My forecast (at least 120, 60 percent sure) was right.
What the encoding does: a few free values, and all other packets at the least, the mean or the greatest value in unknown numbers.
What stays true: the learned rules decide, on both recorders. Ours finds packets faster and decided every row here. On the 111 rows that both call impossible neither is clearly faster (median 0.69 seconds for ours and 0.24 for z3, which is faster on 51). Ours is not needed to find packets.
