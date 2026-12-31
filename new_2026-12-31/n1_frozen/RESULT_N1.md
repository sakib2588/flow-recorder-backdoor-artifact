# N1 result: frozen learned rules against the published TTL triggers

December 29, 2026. Plan and pass marks: PLAN_N1.md, unchanged. Rules and solver: the 21 files of auto/FREEZE_1.md5, unchanged.

## Verdict (arm B: trigger kept, other client TTL columns free)
Mark 1 (built in at least 99 percent) is met on both recorders.
Mark 2 under the driver checksummed before the run: MISSED on go-flows (1,385 of 2,524, 0.5487, on each trigger), met on nProbe.
Mark 2 under the solver's frozen matching rule, applied after that score was seen: met on both.
Report both, the checksummed verdict first. PLAN_N1.md did not define a tolerance for "as requested".

The table gives the counts under the frozen matching rule.
| Recorder, trigger | Built | Returned as requested |
|---|---|---|
| go-flows, first packet (T1) | 2,524 of 2,524 | 2,524 |
| go-flows, largest 66 (T2a) | 2,524 of 2,524 | 2,524 |
| go-flows, 66 and 61 (T2b) | 2,524 of 2,524 | 2,524 |
| nProbe, largest 66 (T2a) | 2,515 of 2,515 | 2,515 |
| nProbe, 66 and 61 (T2b) | 2,514 of 2,515 | 2,514 |
The trigger columns came back exactly in every built row. One nProbe row was answered impossible.

## Scorer change made after the first go-flows score
The first score (score_goflows.txt) gave 0.5487 on each go-flows trigger. Every miss was a standard deviation of packet length, which n1.py compared at a relative 1e-9. The largest relative difference in the T1 mismatches was 1e-6. The frozen rule (r3/infer.same, used by the earlier 3,000-row test) is min(1e-6 * max(1, |value|), 0.005). n1_rescore.py applies it, with trigger columns still exact, and gives 1.0000 (rescore_goflows.txt). The nProbe scores are 1.0000 under both scorers. The pass mark, captures and recorder outputs did not change.

## Arm A (typed as published, no mark)
go-flows: impossible for all 7,572. nProbe T2a: 1,234 built, 1,281 impossible. nProbe T2b: 2,514 built, 1 impossible.
The built nProbe arm-A rows were not replayed, so they are candidates only.

## Limits
These rows are not unseen: earlier solver runs used them. Connections over 200 packets are left out (48 rows on go-flows, 32 on nProbe). The packets do not carry the attack's payload, nothing was sent over a network and no model was trained.
