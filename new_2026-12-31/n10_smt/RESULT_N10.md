# N10 result, December 31, 2026: z3 on our learned go-flows map (not PANTS)
150 rows, 75 real and 75 forged, 15 of each a size. Plan and program unchanged (MD5_N10). No row where the two disagree.
| Packets | Real: ours built | Real: z3 built | Forged: ours answered | Forged: z3 answered |
|---|---|---|---|---|
| 2-10 | 15 | 15 | 15 | 15 |
| 11-25 | 15 | 6 | 15 | 15 |
| 26-50 | 15 | 2 | 15 | 15 |
| 51-100 | 15 | 0 | 15 | 14 |
| 101-200 | 15 | 0 | 15 | 11 |
| Sum | 75 | 23 | 75 | 70 |
Ours: real rows at most 0.72 s, forged rows at most 62.6 s. z3: up to 60 s for each of seven questions a row; greatest 246.7 s. z3 confirms 69 of our 74 impossible verdicts; the other 5 ran out of time. One forged row was writable and both built it.
What z3 leaves open are always the length or the window sums (means and standard deviations).
Forecast was wrong: I guessed z3 answers most rows up to 25 packets. It built 6 of 15 real rows of 11 to 25.
Limits: one general solver, one encoding family written by us, a time budget, a busy laptop. A better encoding may do more. Trial rows are among the 150.
Added after a recount: 29 of the 75 changed rows break a one-line rule, and one is the real row unchanged. Without these 30, ours answers 45 of 45 and z3 44 of 45: z3 is weak at finding packets, not at ruling them out. Five rows ran at a time on a busy laptop.
