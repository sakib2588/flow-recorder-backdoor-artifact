# N8b: try to break the IMPOSSIBLE verdicts (go-flows)
Written December 31, 2026, 10:34 AM, before any recording or verdict of this test. Solver: a byte copy of the frozen files (snap/, checked against FREEZE_1.md5), so auto/ is not written.

## Attack A: real long connections (fuzz.py)
Random connections of 6 to 40 packets, six shapes: (1) normal open, data, close; (2) any flag byte on every packet, any sequence numbers; (3) many FIN packets without the ACK that would end the flow; (4) times at whole-second edges, equal times, gaps up to 299.99 s, one side silent over 300 s, durations near 1,800 s; (5) extreme values (TTL 0 and 255, length up to 65,535, window 0 and 65,535); (6) few values with many ties. 600 connections per shape. Every row go-flows writes with 6 to 40 packets is writable by construction, parts of split connections included. All 48 learned columns, time columns too.
Mark: no IMPOSSIBLE. Any one is recorded again alone and reported. UNDECIDED and time-outs (60 s) are counted.

## Attack B: near-miss rows against my own exact search (near.py, mysearch.py)
Rows of recorded connections with moderate values. In one group of cells (TTL, length or window of one side, or the gaps of one side; group size 5 or more) the sum is moved by -2..2 and the sum of squares by -6..6, sometimes min or max by 1. mysearch.py decides each group by exhaustive search over multisets and composes times and flags. It does not import the solver. A packet list it finds is recorded with go-flows. Up to 3,000 rows.
Positive control: 1,000 rows really written; my search gets only the row and must give packets that record to all 48 cells. Mark: 95 percent or more. Below that, the silence of attack B means little.
Hit: solver IMPOSSIBLE and a recorded packet list that writes the row. Also reported: solver BUILT where my search finds no packet list.
Mark: no hit.

## Forecast (guess)
No wrong IMPOSSIBLE in A: 0.55. No hit in B: 0.75.

## Limits
Laptop, at most 4 workers. go-flows only. Only packet lists a capture can hold.

## Addition, 10:45 AM, after attacks A and B gave no hit: attack C (edges.py)
B never moves the duration or a flag count. C moves them: half the rows get a duration at the edge the gaps allow (2 ms below to 1 ms above the least, or the greatest for one-sided connections), half get all ten flag counts redrawn, often 0 or all packets. 2,000 rows, base connections 40 percent one-sided. Same search, solver and hit rule.

## Addition, 10:47 AM: attack D (hard.py)
Counted after B: of its 2,189 impossible rows only 50 needed a search (1,534 fail the odd/even rule, 605 simple bounds). D builds groups that pass both rules, mostly near the least or greatest possible sum of squares, from 60,000 candidates, and keeps the 1,000 feasible and 1,000 infeasible rows that cost my search the most. Same solver and hit rule.

## Addition, 11:02 AM: replay of BUILT (built.py)
A to D never recorded the solver's own packets. built.py reruns A to D, takes every packet list the solver returned as BUILT, records it with go-flows and compares all 48 cells. Mark: every BUILT writes its row in exactly one record. Each miss is reported.
