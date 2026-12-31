# N3 result

Written December 30, 2026. PLAN_N3.md MD5 2de711960face4bd8a381f4d5406b213. nProbe recordings ran on the PC from 10:23 AM to 10:25 AM. Available memory stayed above 13,000 MB. Each run used systemd-run MemoryMax=4500M and MemorySwapMax=0.

A miss is reported as a miss. Pass marks were not changed. The stored Tuesday rebuilds were not regenerated.

## N3-A. Full exported-column certificate

Pass mark, each recorder apart: at least 2,970 of 3,000.

go-flows, from n3a_goflows.json:
- full-column match: 0 of 3,000. Mark missed.
- learned-38 match: 3,000 of 3,000.
- columns compared: 48.
- misses are the 10 window and PSH columns: apply(min/mean/max/stdev(tcpWindowSize)) and apply(tcpPshTotalCount), forward and backward.

ipfixprobe, from n3a_ipfixprobe.json:
- full primary match: 0 of 3,000. Mark missed.
- learned-12 match: 3,000 of 3,000.
- histogram match: 0 of 3,000. No mark.
- primary misses: stcpo 3000, stcpm 3000, tcpsynsize 2978, dtcpo 2963, dtcpm 2963, dflg 370.

nProbe, from n3a_nprobe.json, after recording auto/g4/tue_nprobe.pcap as work/np_tue_nprobe.json:
- recorded rows: 3,000.
- full-column match: 39 of 3,000. Mark missed.
- learned-19 match: 3,000 of 3,000.
- columns compared: 27, every exported column except IPV4_SRC_ADDR, IPV4_DST_ADDR, L4_SRC_PORT, L4_DST_PORT, and PROTOCOL.
- column misses: SERVER_NW_LATENCY_MS 2927, CLIENT_NW_LATENCY_MS 2919, RETRANSMITTED_IN_PKTS 780, ICMP_TYPE 774, ICMP_IPV4_TYPE 774, RETRANSMITTED_OUT_PKTS 263.

## N3-B. Published packet edit

This mark tests the published packet edit. It does not prove that no other packet list can write the typed row.

### go-flows

Population: N1 arm A Impossible rows, 2,524 per trigger. Missing packets: 0.

Mark 1, from n3b_goflows.json: among scored Impossible rows, typed-row matches on every learned column.
- T1: 0 of 2,524. Mark passed.
- T2a: 0 of 2,524. Mark passed.
- T2b: 0 scored. All 2,524 rows had one client packet that was both the recorded minimum and the recorded maximum, so they were counted apart and not scored. Mark 1 was not tested on a scored T2b row.

Recorded TTL columns, from n3b_goflows_columns.json, including the T2b rows that mark 1 left unscored:
- T1: min 2,524, mean 2,524, max 2,524, stdev 0. Non-TTL learned columns matched 2,524. Every Impossible T1 row had recorded min TTL equal to max TTL.
- T2a: min 1,245, mean 0, max 1,245, stdev 0. Non-TTL learned columns matched 2,524.
- T2b: min 2,512, mean 0, max 0, stdev 0. Non-TTL learned columns matched 2,524.

On the inspected T1 row 1499170529268|192.168.10.51|36404|185.170.48.239|30228, the typed forward TTL stdev is 0.4714045207910317 and the recorded stdev is 0.5773502691896247. n1.py typed that stdev with statistics.pstdev. The learned go-flows rule and the go-flows source both use sample standard deviation with divisor n-1. For the typed list [65, 64, 64], population stdev is 0.4714045207910317 and sample stdev is 0.5773502691896257.

### nProbe

Packet recovery used the original nProbe 5-tuple and truncated milliseconds. recover_nprobe matched 1,281 of 1,281 T2a Impossible packet counts and 1 of 1 T2b.

Mark 1, from n3b_nprobe.json:
- T2a: the script scored 1,281 N1 Impossible ids and found 0 typed-row matches on every learned column. Mark passed on that count.
- Those 1,281 ids name 1,279 distinct original nProbe rows. Two original rows are each named by two ids, one id in each direction. The published-edit capture therefore held those two connections twice. nProbe wrote 1,279 rows. Unique-key typed match: 0 of 1,279. The two repeated ids also matched 0 typed rows.
- On all 1,281 scored ids, the recorded MAX_TTL differed from the typed row.
- T2b: 0 scored. The one Impossible row had one client packet that was both the recorded minimum and the recorded maximum, so it was counted apart. Mark 1 was not tested on a scored T2b row. The recorded row has MIN_TTL 128 and MAX_TTL 128. The typed row has MIN_TTL 61 and MAX_TTL 66. The recorded row does not match the typed row on every learned column.

Mark 2, from n3b_nprobe_built.json, after solving arm A BUILT rows again:
- T2a: 1,234 of 1,234 rebuilt, 0 failed, 48,842 packets. Recorded rows 1,234. Learned-column match 1,234 of 1,234. Rate 1.0. Mark passed.
- T2b: 2,514 of 2,514 rebuilt, 0 failed, 70,301 packets. Recorded rows 2,514. Learned-column match 2,514 of 2,514. Rate 1.0. Mark passed.

## N3-C. go-flows source check

From n3c_goflows.json: 48 of 48 learned columns match a registration line in the public go-flows source. Mismatch list is empty. No numeric mark.

## N3-D. Cross-recorder replay

No pass mark.

go-flows Tuesday rebuild recorded by ipfixprobe, compared with the original ipfixprobe Tuesday row on the 12 learned columns:
- script match: 0 of 3,000.
- rebuilt ports written as more than one row: 276.
- rows with one original row and one rebuilt row: 2,722. Learned-12 match among those: 0. Packet-count match among those: 2,722.

nProbe Tuesday rebuild recorded by go-flows, compared with the original go-flows Tuesday row on the 48 learned columns:
- script match: 0 of 3,000.
- rows with one original row and one rebuilt row: 2,233. Learned-48 match among those: 0. Packet-count match among those: 1,940.

go-flows Tuesday rebuild recorded by nProbe, from n3d_nprobe.json and a recount of work/np_n3d_nprobe_of_goflows.json:
- recorded rows: 3,283.
- script learned-19 match: 0 of 3,000.
- rows with one original nProbe row and one rebuilt row: 2,742. Learned-19 match among those: 0. Packet-count match among those: 2,742.
- other cardinalities, original rows then rebuilt rows: 2 and 2 on 229 rows, 3 and 3 on 14, 1 and 2 on 8, 4 and 4 on 2, 9 and 6 on 2, 2 and 1 on 2, 2 and 3 on 1.

## Still open
- The manuscript now carries these counts. The rebuilt PDF is 21 pages. SHA256 7b47f75f7d8750e36686f46aa117542b56d75204243520c85e277164093f2afb.
- No novelty grade is claimed. A fresh blind grade is still required.
