# N12: what do hand-written checks miss?
Written December 31, 2026, 11:10 AM, before any verdict of this test. go-flows only.

## Question
A reader can say: a few consistency checks would reject impossible rows, no recorder model needed. How many edited rows pass the checks and still cannot be written by any packets?

## Rows
Real go-flows rows of the six fresh captures of N7 (connections written as one row, 6 to 100 packets). 1,500 targets and, for each, a random donor row.
Four edits in the table: copy4 and copy8 (4 or 8 cells taken from the donor; counts and start time kept), scale (mean and spread of one group times 1.1), donormax (greatest value of one group raised to the donor's).
## Checks, each level includes the one before
- L1 order and range: min <= mean <= max, spread not negative, no spread without range, TTL, window, length limits, flag count <= packets.
- L2 arithmetic: min, max and mean x count are whole numbers; octets = mean length x count; the whole-second gaps fit in the duration.
- L3 spread: a whole sum of squares gives that spread, it has the parity of the sum, and it lies between the least and greatest possible for that min, max and count.
- Repair: the edited row after a hand repair that snaps every group to L3. This is the strongest attacker without a solver.
## Verdicts
Frozen solver on every row that passes L1, and on every repaired row. My own exhaustive search (no solver code) decides each row too. BUILT packets are recorded and compared to all 48 cells.
## Report
Per edit and level: rows, written (replayed), impossible (confirmed by my search, or not settled by it), undecided. A row the solver calls impossible and my search can write is a wrong NO and is reported.
## Forecast (guess)
After L1 most edited rows are still impossible. After L3 or repair, under 10 percent are. If so, the method's added value on a NO is small beyond careful arithmetic, and that will be said.

## Addition, 11:29 AM, after a 40-target pilot (seed 1) and before the full run
The pilot suggests most edited rows that pass L2 are impossible only because of the spread. That could be a late decimal. So for every edited row called impossible, the largest relative change of any cell that the hand repair needed is recorded, in bands up to 0.1 percent, 1, 10 and above. The repair is not the nearest writable row, so this is an upper bound on the distance. Also fixed after the pilot: my search did not count rejected calls against its budget and ran past the time limit.
