# N6 result

PLAN_N6.md MD5 stayed aa3777ddd635b4f331c540afea636772.
The probe recording wrote 48 rows. Training flows were 32. Held-out flows were 16.
The rule file is n6_rules.json, MD5 42260a55bd23104ca4556133b6876296, written before any Tuesday solve.
FREEZE_1.md5 checked from auto/ and all 21 files matched.

## Learned columns
SERVER_NW_LATENCY_MS was learned as trunc_or_zero.
CLIENT_NW_LATENCY_MS was learned as trunc_or_zero.
RETRANSMITTED_IN_PKTS was learned as repeated.
RETRANSMITTED_OUT_PKTS was learned as repeated.
ICMP_TYPE was learned as ipv4_times_256.
ICMP_IPV4_TYPE was not learned.

## Tuesday inversion
The solve built 3000 of 3000 rows. Failed rows were 0. The capture holds 96686 packets. The slowest solve was 0.5325655937194824 s.
nProbe wrote 3000 rows.
Match on the 27 compared columns was 2998 of 3000.
Match on the old 19 learned columns was 2999 of 3000.
The pass mark is 2970. pass_2970 is true.

## Misses
Two rebuilt rows missed.
Row 701, id 0e1dd2b5b57678a340e0c77cafde1308, matched the 19 learned columns and missed ICMP_TYPE and ICMP_IPV4_TYPE. ICMP_TYPE was 28672.0 and the recording wrote 26112.0. ICMP_IPV4_TYPE was 112.0 and the recording wrote 102.0. RETRANSMITTED_IN_PKTS was 2.0 on both the original row and the recording.
Row 1027, id 14ffa11185428b97cbcb1aa6d64b9014, missed FLOW_END_MILLISECONDS and did not match the 19 learned columns. FLOW_END_MILLISECONDS was 1499189241311.0 and the recording wrote 1499189241017.0.

The column miss counts were ICMP_TYPE 1, ICMP_IPV4_TYPE 1, and FLOW_END_MILLISECONDS 1.

## What this does not show
The stored nProbe Tuesday rebuild was not regenerated.
ICMP_IPV4_TYPE was not inverted under a newly learned rule. The 27 compared columns still include it.
No novelty grade is claimed.
