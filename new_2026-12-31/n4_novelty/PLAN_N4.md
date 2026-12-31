# N4: invert the same Tuesday go-flows rows on all 48 learned columns

Written December 30, 2026, 11:53 AM, before any new solve or recording for this experiment. The pass mark does not change after the first new solve.

## Why
The stored Tuesday go-flows rebuild was solved from a 38-column table. The learner found 48 columns. The 10 columns absent from that table are apply(min/mean/max/stdev(tcpWindowSize)) and apply(tcpPshTotalCount), forward and backward. N3-A replayed the stored rebuild and matched 0 of 3,000 rows on all 48 learned columns. This experiment asks the frozen solver for those 48 columns and scores a new capture.

## Programs
The 21 files of `auto/FREEZE_1.md5`, unchanged. Matching is `r3/infer.same`. Solver limits stay `max_packets=200` and `max_steps=20000`. New code reads stored ids, records captures, calls the frozen solver, and compares. The frozen files are not edited. `PLAN_N3.md` is not edited. The stored Tuesday rebuild is not regenerated.

## Rows
The 3,000 connection ids in `auto/g4/tue_goflows.json`. Those ids are the Tuesday connections already used for the 38-column certificate. They are not a new unseen draw.

Original values: record `repair3/Tuesday.pcap` with the N3 go-flows feature list, which exports the 48 learned columns. Match each stored id to its original connection by the Tuesday hash id. The target row is those 48 learned columns. The 38 values stored in `tue_goflows.json` are not the target.

## Solve and replay
For each of the 3,000 ids, call the frozen go-flows solver with all 48 learned rules and the original 48-column values. Write the built packets to a new capture under `n4_novelty/work/`. Record that capture with the same N3 go-flows feature list. Match each rebuilt row by the synthetic client port written for that id.

## Pass mark
At least 2,970 of 3,000 rebuilt rows match the original row on all 48 learned columns.
The match on the old 38 columns is reported beside it.
A row the solver does not build counts as a miss.
A row the recorder does not write as one row counts as a miss.
Miss counts are reported for each of the 10 window and PSH columns.

## Not shown
Packets are not sent over a network. No model is trained. The rebuilt packets do not carry the attack payload.

## Run place
go-flows on the laptop.

## Not started by this plan
nProbe, a second nProbe build, a widened rule language, a published-method baseline, and a claim that no packet list can write a typed Impossible row.
