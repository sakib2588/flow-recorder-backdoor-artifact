# N12 result: what hand-written checks miss, December 31, 2026, 12:01 PM (go-flows)
1,500 real rows from the six N7 captures, four table edits each: 5,580 edited rows. Plan frozen before the run (PLAN_N12.md, MD5_N12), one addition after a 40-row pilot, written there. Control: all 1,500 unedited rows pass all three check levels and the repair leaves them unchanged.

## The edited rows
| Checks passed (each includes the one before) | Rows | Written (replayed) | Refused (IMPOSSIBLE) | Undecided |
|---|---|---|---|---|
| Order and range | 3,459 | 236 (6.8%) | 3,214 | 9 |
| + arithmetic | 1,790 | 234 (13.1%) | **1,555 (86.9%)** | 1 |
| + spread | 247 | 234 (94.7%) | 13 (5.3%) | 0 |

2,121 edited rows fail the first level. Of the 1,555 refusals after arithmetic checks, my own search confirms 1,371; 184 it could not settle.

By edit, rows passing order, range and arithmetic, refused: copy4 303 of 384, copy8 170 of 199, donormax 1,071 of 1,194, scale 11 of 13. Without donormax: 484 of 596 (81.2%).

Refusals are not late decimals: for the rows that pass arithmetic but fail the spread check, the hand repair had to change some cell by more than 10 percent in 1,433 of 1,542 (an upper bound; the repair is not the nearest writable row).

## The repaired rows (hand repair to all three levels, 5,580)
5,494 written (98.5%), 81 refused (51 confirmed, 30 unsettled), 3 BUILT that did not replay, 2 undecided that my search writes.

## No wrong refusal found
16 refusals where my search had packets that did not record correctly were followed up (inspect.py, 100 packet orders each): all 16 are faults in my search. 14 carry spread 0 for a single gap, where go-flows writes NaN; 2 carry values on a side with no packets.

## Fault found in the solver
3 BUILT answers here, and 53 of 4,299 in N8b attack A, do not replay: packets were placed more than the recorder's idle timeout apart and the answer was still BUILT. The paper must count a YES only after replay, or the solver must answer undecided there.

## What this says for novelty
- Usable: "Most edited rows that pass order, range and arithmetic checks cannot be written by any packets (1,555 of 1,790)."
- To be said beside it: a fourth check on the spread removes almost all of them; only 13 of 247 rows passing that check are refused. So the method adds little on a refusal over careful arithmetic. That check needs the recorder's formulas (n-1 spread, whole-second gaps, no spread for one value), which the method learns and a closed recorder does not publish. Whether published attacks check the spread was not looked up.
- The strong side stays YES: packets for a finished row, which no check gives.

## Limits
go-flows only. The four edits are mine, not published attacks. Real connections of 6 to 100 packets. My search assumes the same column meanings as the learned rules.
