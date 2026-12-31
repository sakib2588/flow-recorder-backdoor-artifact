# N6: separate the tied nProbe hypotheses, then invert Tuesday

Written December 30, 2026, before any N6 probe recording, solve, or Tuesday inversion. The pass mark does not change after the first N6 probe recording.

## Why
N5 recorded 48 probes. ICMP_IPV4_TYPE was the only column with one matching hypothesis. Latency tied because trunc and floor3 are the same function on integer microseconds, and because the bare gap formulas were scored as zero when the handshake was absent. Retransmission tied because every N5 retransmission was an exact repeat. ICMP_TYPE tied because every probe retransmission byte count stayed below 256. This plan uses a new probe set that can separate those ties. It does not edit PLAN_N5.md, the frozen language, or the N5 rule file.

## Programs
The 21 files of `auto/FREEZE_1.md5`, unchanged. Matching is `r3/infer.same`. Solver limits stay `max_packets=200` and `max_steps=20000`. New code may call the frozen solver. It may not edit a frozen file. The stored Tuesday nProbe rebuild is not regenerated.

## New probes
A new capture `n6_novelty/work/n6_probes.pcap` holds 48 TCP flows.
Client address 10.1.0.1, server address 10.2.0.1, server port 5555, client ports start at 31000.
The first 32 flows are training. The last 16 flows are held out.

Handshake gaps use odd and even microsecond values, including 3, 7, 11, 57, 297, and 1000. Client and server gaps vary separately.
Some flows repeat an earlier data segment exactly.
Some flows send a later packet whose sequence number is behind the next expected sequence and whose payload length differs from the earlier segment.
Some flows retransmit enough client bytes that the client retransmission byte count is greater than 255.
Four flows have no SYN handshake.

## Language
A column is learned only when exactly one hypothesis matches every training row and every held-out row.
A bare gap formula does not apply to a flow with no handshake. The matching or-zero formula returns 0 on that flow.
On integer microseconds, floor of half the gap to three decimals is the same function as `(gap_us // 2) / 1000`. This plan keeps only the second form.

Latency hypotheses, client and server separately:
- zero on every row
- gap_us / 1000
- gap_us / 2000
- `(gap_us // 2) / 1000`
- half the gap rounded to three decimals
- zero when the flow has no handshake, otherwise one of the four gap formulas above

Retransmission hypotheses, client and server separately:
- zero on every row
- the count of packets on that side whose sequence number is behind the next expected sequence and that carry payload, SYN, or FIN
- the count of packets on that side that repeat an earlier sequence number and payload length

ICMP hypotheses:
- zero on every row
- ICMP_TYPE equals the client retransmission packet count
- ICMP_TYPE equals the client retransmission byte count
- ICMP_TYPE equals ICMP_IPV4_TYPE times 256
- ICMP_TYPE equals the low byte of the client retransmission byte count, times 256
- ICMP_IPV4_TYPE equals the client retransmission packet count
- ICMP_IPV4_TYPE equals the low byte of the client retransmission byte count
- ICMP_IPV4_TYPE equals the client retransmission byte count

The client retransmission byte count is the sum of IP lengths of the client packets counted by the behind-sequence rule. That is the same byte measure the frozen nProbe learner found for IN_BYTES.

## Learn, then freeze the rules
Record the N6 probe capture with nProbe. Learn on the N6 probe rows only. Write `n6_novelty/n6_rules.json` and its MD5 before any Tuesday solve.

## Rows and pass mark
The 3,000 ids in `auto/g4/tue_nprobe.json`. Original values come from `repair3/np_Tuesday.json`.
The compared columns are the 27 N3-A nProbe columns.
At least 2,970 of 3,000 rebuilt rows match the original row on all 27 compared columns.
The match on the old 19 learned columns is reported beside it.
A row the solver does not build counts as a miss.
A row the recorder does not write as one row counts as a miss.

## Solve and replay
For each id, call the frozen nProbe solver with the old 19 learned rules. Apply each newly learned rule by changing handshake times or by turning existing packets into retransmissions, without changing the old 19 column values and without exceeding 200 packets. Write a new capture. Record it with nProbe. Match each rebuilt row by the synthetic client port.

## Run place
Probe generation, learning, and the solve run on the laptop.
nProbe runs on the PC only when available memory is at least 8,000 MB, rechecked immediately before the run, under systemd-run MemoryMax=4500M MemorySwapMax=0.

## Not shown
Packets are not sent over a network. No model is trained. The rebuilt packets do not carry the attack payload.
No novelty 7.5 claim.
