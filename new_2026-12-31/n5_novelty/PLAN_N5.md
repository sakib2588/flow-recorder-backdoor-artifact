# N5: learn and invert the unlearned nProbe columns

Written December 30, 2026, 12:11 PM, before any new probe recording, solve, or Tuesday inversion. The pass mark does not change after the first new probe recording.

## Why
The Tuesday nProbe certificate matched 19 learned columns. The N3-A replay of that stored rebuild matched 39 of 3,000 rows on the 27 compared columns. The misses were latency, retransmission packet counts, and ICMP. The frozen learner log marks both latency columns constant 0, and it found no rule for the retransmission or ICMP columns. This experiment uses a new probe set and a new labeled language. It does not edit the frozen language.

## Programs
The 21 files of `auto/FREEZE_1.md5`, unchanged. Matching is `r3/infer.same`. Solver limits stay `max_packets=200` and `max_steps=20000`. New code reads stored ids, builds probes, records captures, calls the frozen solver, and compares. The frozen files are not edited. `PLAN_N3.md` and `PLAN_N4.md` are not edited. The stored Tuesday nProbe rebuild is not regenerated.

## New probes
A new capture `n5_novelty/work/n5_probes.pcap` holds 48 TCP flows.
Each flow uses client address 10.1.0.1, server address 10.2.0.1, server port 5555, and a distinct client port starting at 30000.
Each flow is a clean handshake, then data, then a FIN close, and stays under 20 packets.
The first 32 flows are the training set. The last 16 flows are the held-out set. The split is fixed here, before recording.

Handshake gaps, in microseconds, cycle through 1, 3, 7, 10, 57, 100, 297, 500, 1000, 2000, 5000, and 10000. Client and server gaps are not always equal.
Retransmission counts cycle through 0, 1, 2, and 3. A retransmission repeats an earlier data segment with the same sequence number and the same payload, on the client side, the server side, or both.
Four flows have no SYN handshake. Their latency target for learning is whatever nProbe writes, and the learner must match that written value.

## New language
A column is learned only when exactly one hypothesis below matches every training row and every held-out row.

Latency, client and server separately:
- zero on every row
- the matching handshake gap in milliseconds, gap_us / 1000
- half the matching handshake gap, gap_us / 2000
- half the matching handshake gap with the microsecond halved first, (gap_us // 2) / 1000
- half the matching handshake gap truncated to three decimals
- half the matching handshake gap rounded to three decimals
- zero when the flow has no handshake, otherwise one of the gap formulas above

The server gap is the time from the client SYN to the server SYN-ACK. The client gap is the time from that SYN-ACK to the next client ACK.

Retransmission, client and server separately:
- zero on every row
- the count of packets on that side whose sequence number is behind the next expected sequence and that carry payload, SYN, or FIN
- the count of packets on that side that repeat an earlier sequence number and payload length on that side

ICMP:
- zero on every row
- ICMP_TYPE equals the client retransmission packet count
- ICMP_IPV4_TYPE equals the client retransmission packet count
- ICMP_TYPE equals the client retransmission byte count
- ICMP_TYPE equals ICMP_IPV4_TYPE times 256
- ICMP_IPV4_TYPE equals the low byte of the client retransmission byte count
- ICMP_TYPE equals the low byte of the client retransmission byte count, times 256

## Learn, then freeze the rules
Record the probe capture with nProbe. Learn on the probe rows only. Write `n5_novelty/n5_rules.json` and its MD5 before any Tuesday solve. Tuesday rows are not read by the learner.

## Rows
The 3,000 connection ids in `auto/g4/tue_nprobe.json`.
Original values are the matching rows of `repair3/np_Tuesday.json`.
The compared columns are the 27 N3-A nProbe columns.

## Solve and replay
For each id, call the frozen nProbe solver with the old 19 learned rules. Then apply each newly learned rule by changing handshake times or by turning existing packets into retransmissions, without changing the old 19 column values and without exceeding 200 packets. Write a new capture under `n5_novelty/work/`. Record that capture with nProbe. Match each rebuilt row by the synthetic client port written for that id.

## Pass mark
At least 2,970 of 3,000 rebuilt rows match the original row on all 27 compared columns.
The match on the old 19 learned columns is reported beside it.
A row the solver does not build counts as a miss.
A row the recorder does not write as one row counts as a miss.
Miss counts are reported for each compared column that misses.

## Not shown
Packets are not sent over a network. No model is trained. The rebuilt packets do not carry the attack payload.

## Run place
Probe generation, learning, and the solve run on the laptop.
nProbe runs on the PC only when available memory is at least 8,000 MB, rechecked immediately before the run, under systemd-run MemoryMax=4500M MemorySwapMax=0.

## Not started by this plan
A second nProbe build, a claim that the frozen language learned these columns, live sending, multi-row inversion, sampled export, and a novelty 7.5 claim.
