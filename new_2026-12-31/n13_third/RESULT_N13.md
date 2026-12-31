# N13 result: the frozen program on tcptrace, a recorder it had never seen
Written December 31, 2026, 1:06 PM. Rules fixed before download: EXAM.md. Run on the PC, /dev/shm/c4_r3/rec3.

## Marks
| Mark | Needed | Got | Verdict |
|---|---|---|---|
| 1. Columns learned, of those varying in ctu20 | at least 60% | 20 of 59 (33.9%) | FAIL |
| 2. Built rows identical after replay, every learned column | at least 99% | 357 of 3,000 (11.9%) | FAIL |
| 3. Real rows called impossible | at most 0.1% | 0 of 3,000 | pass, but weak |

## What was right
- All 20 learned rules hold on all 3,941 one-record rows of ctu20 (none wrong): packets, resets, ACKs, data packets and bytes, pushed packets, SYN, FIN, largest and smallest segment, per side.
- The time-limit learner found an idle cut (safe up to 217.197 s).

## Why it failed (read after the exam; nothing was edited or rerun)
- Learner: its vocabulary does not reach 39 varying columns: timestamps, averages, windows, retransmissions, out of order, urgent, probes, idle and transmit times, throughput, unique bytes, options.
- Solver: it encodes only rules over "every packet" on values it knows (no "payload", no "packets with payload"). It skipped 10 of the 20 rules and still answered BUILT.
- On the other 10 rules, 2,834 of 3,000 (94.5%) replay identically. 166 split into several records: 122 a SYN after FIN or RST, 44 SYN packets with new numbers. The end learner has no SYN split.
- Mark 3 is weak because the solver refused nothing and skipped half the rules.

## Adapter
ex.py, md5 93cb00c8ddf4dfd660b368930968a33e. New: how to run the recorder and read its CSV, x/y cells split in two, payload bytes + 40 per packet for the time-limit learner only (noted in EXAM.md before learning). Frame writing copies the frozen g4/bridge4.py. Non-numbers were N, Y, NA; the Y/N option columns read as blank, which can only raise the share of mark 1. Frozen files on the PC: 13 present, all unchanged; 8 not needed were not copied. Laptop originals 21 of 21.

## What this means for the paper
"One frozen program works on a recorder it has not seen" is not supported. It learned tcptrace's counting columns exactly and nothing beyond, and could not turn them all into packets. The paper should report this exam as failed. tcptrace is now seen: a changed learner or solver needs another unseen recorder.
