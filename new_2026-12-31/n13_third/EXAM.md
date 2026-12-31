# N13: the frozen program on a recorder it has never seen
Written December 31, 2026, 1:02 PM, before the recorder was downloaded or any output of it was seen.

## Recorder
tcptrace. Chosen because it was never run in this project, writes a row for every TCP connection it sees (so the frozen learning probes are not thrown away), and writes many columns. It is the ancestor of tstat, which this project ran on December 25 (before the freeze of December 29) for another purpose; the learner and solver were never fitted to either.

## What is frozen
FREEZE_1.md5: learner (infer.py, cut.py, probes), time-limit learner (g2), solver (gsolve, momsolve, timesolve). Copies are checked against it. Nothing in them is edited. The frozen probe captures are used as they are.

## What may be written new (the adapter, as the paper says an adapter is written by hand)
Run the recorder with its documented options for one long CSV row per connection; key rows by client port; name its two packet-count columns; leave out address, port and row-number columns. A cell holding two numbers as x/y is split into two columns. No unit is converted and nothing about how a column is computed is told to the learner or solver.

## Data
Six public captures already on disk (N7), which this recorder has never read. ctu20 is set aside to check the learned rules and to list the varying columns. Build test: 3,000 connections of the other five (fewer if there are fewer), chosen by hash, written as one row, 2 to 200 packets.

## Marks (from auto/PLAN.md version 2, December 29)
1. Learned (held out 1.0000 on the probes) at least 60 percent of the columns that vary in ctu20, addresses, ports and row numbers not counted. The list is fixed before learning.
2. Built rows identical after replay in every learned column: at least 99 percent.
3. Real recorded rows called impossible: at most 0.1 percent.
Also reported: learned rules that are wrong on ctu20 rows; rows built, undecided; BUILT that does not replay.

## Forecast (guess)
Mark 1 fails more likely than not. All three met: 0.2. A fail is reported as the limit of the method's reach, and the recorder is not swapped after any output of it has been seen.

## Note, 1:04 PM, after seeing the column names only, before any learning
The time-limit learner matches probe packets to rows by packets and bytes per side. tcptrace counts payload bytes, so for that learner only, bytes = payload bytes + 40 x packets (the probes carry no options). The column learner sees every column as written. The downloaded recorder is Debian's tcptrace 6.6.7-6+b2, sha256 4a6aad4d...3c2d95 checked, run with -l --csv -n.
