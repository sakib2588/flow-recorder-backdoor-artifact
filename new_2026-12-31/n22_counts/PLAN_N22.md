# N22: is z3 weak on go-flows only because of our encoding? Written 09:39 PM, December 31, 2026, before any test row was given to the new program
Why: in N14 z3 built 75 of 150 real go-flows rows. Two weak points of that encoding are known now: the bit-vector form was skipped when rounding left more than one possible sum, and no form used counts of equal values.
New encoding: a field on one side is D distinct values with counts, least and greatest included, D from 3 up. The counts add to k, and the sum and the sum of squares of the values are bit-vector terms. It can only find answers; when it finds none, the encodings of N14 follow in the time left. Every possible sum in the rounding range is tried.
Not used: anything from our own solver.
Tuning: only on the 40 trial rows of N14 (other hash salt). Then frozen by checksum.
Test: the same 300 go-flows rows, 300 seconds a row, PC, six rows at a time, z3 alone (ours is not run again). Every built list is put through the learned rules and replayed through go-flows.
What the paper says, fixed now, with the same level as N14: z3 builds at least 80 percent of the 150 real rows: a general solver with this encoding is enough on go-flows too, and the claim that our solver is needed is taken out. Fewer: the claim stays, with both encodings reported. Both numbers are printed whatever they are.
Forecast: z3 with counts builds at least 120 of 150 (60 percent sure).

## Frozen 09:52 PM, December 31, 2026, after tuning on trial rows only
The trial set has 20 go-flows rows (10 real), not 40 as written above; the other 20 are nProbe rows. Counts of a few distinct values alone did not help (4 of 10 at 20 seconds, the old encoding 4). What helped on 32 trial questions: a few free values, and all other packets at the least, the mean or the greatest value in unknown numbers. solve22.py now tries six forms (MIX), each with a fixed share of 80 percent of the time, then the encodings of N14. At 60 seconds: 7 of 10.
Risk for the changed rows: the new forms cannot prove a row impossible, so this run may confirm fewer than the 109 of N14. Both runs are reported.
One trial row has the same cells as five of the 300 test rows (four real, one changed, 6 packets each). Counts are given with and without them.
