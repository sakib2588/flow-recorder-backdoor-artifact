# N14 result, the fair z3 test (both recorders final)
**Later the same day a second encoding built 145 of the 150 real go-flows rows. Mark (2) below is overturned; see `../n22_counts/RESULT_N22.md`.**
Plan and frozen files: PLAN_N14.md, MD5_N14, FROZEN_AT.txt (4:22:20 PM, December 31, 2026). Verdict tables: tab14.py on out/*.jsonl.
## nProbe: z3 is as good as our solver
- 300 new rows (150 real, 150 changed): the same verdict on all, 282 built and 18 impossible, none undecided. Median 0.009 s for ours and 0.046 s for z3, greatest 0.3 and 0.4 s.
- 6,210 hard rows with known truth: both right on all, 5,177 built and 1,033 impossible.
- By mark (1) of the plan, the paper says that a general solver is enough for the learned nProbe rules. What decides there is the learned rules, not our solver.
## Replay of the 282 built nProbe lists
| z3 lists | written again | when made |
|---|---|---|
| as in the frozen program | 215 of 282 | planned |
| gaps at most half the shortest limit | 215 | after seeing the result |
| all learned time limits written exactly | 187 | after seeing the result |
| z3's values, packets mixed and spaced evenly like ours | 282 | after seeing the result |
Ours: 282 of 282 in all four runs. The first line is a fault of MY time encoding, which sent one side after the other, and not a weakness of z3.
**What this shows.** Every list above meets the learned column rules, and still up to a third is not written as the row. The learned time limits are only approximate, and the frozen solver avoids their edge by even spacing. So a built answer needs the replay, and the even spacing is part of the method and should be described.
**My two wrong guesses on the way:** the edge of one limit (margin run), and an early FIN or RST (finprobe.py: 198 made connections, none cut). ablate14.py then changed one property at a time: only the times matter.
## go-flows: z3 builds half of the real rows, ours all
300 new rows, 38 columns without time, 300 seconds a row for each solver, PC (Ryzen 5 8500G), six rows at a time on 12 threads. File out/goflows.jsonl, numbers by facts14.py.
| | ours | z3 |
|---|---|---|
| 150 real rows, built | 150 | 75 (75 undecided) |
| by size 2-10, 11-25, 26-50, 51-100, 101-200 (30 each) | 30, 30, 30, 30, 30 | 30, 30, 12, 3, 0 |
| 150 changed rows: impossible, built, undecided | 119, 31, 0 | 109, 13, 28 |
| greatest seconds, real and changed rows | 0.1 and 53.0 | 300 (limit) |
| built lists that go-flows wrote again in all 38 columns | 181 of 181 | 88 of 88 |
- No contradiction and no list that breaks a learned rule. Largest real row z3 built: 69 packets.
- Where z3 stayed open, the open question was mostly the mean and standard deviation of window or length (z3_why).
- Mark (2): z3 built 50 percent of the real rows, under 80, so the paper may say that our solver is needed on go-flows, under this encoding and time limit.
- Forecast (2), under half of the real rows, was wrong by one row: z3 built exactly half.
- The 29 rows finished before 4:32 PM shared the PC with other work and were solved again with the same program (decided before the rerun). No verdict changed. The rerun values are used.
## Limits
Agreement of the two solvers says nothing about whether the learned rules are right; the replay and the 6,210 rows do. Another encoding or solver may do better than ours of z3 on go-flows.
