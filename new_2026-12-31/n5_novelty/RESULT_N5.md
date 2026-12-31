# N5 result

PLAN_N5.md MD5 stayed 9a217ca0e863634e4d827fa8189bb1a2.
The probe recording wrote 48 rows. Training flows were 32. Held-out flows were 16.
The rule file is n5_rules.json, MD5 7590978c0d1b9800b8f45f9c83b2b836, written before any Tuesday solve.

## Learned columns
ICMP_IPV4_TYPE was learned as the low byte of the client retransmission byte count.
SERVER_NW_LATENCY_MS was not learned. Four hypotheses matched every probe row: trunc, trunc_or_zero, floor3, and floor3_or_zero.
CLIENT_NW_LATENCY_MS was not learned, for the same four hypotheses.
RETRANSMITTED_IN_PKTS was not learned. The behind-sequence count and the repeated-payload count both matched every probe row.
RETRANSMITTED_OUT_PKTS was not learned, for the same two counts.
ICMP_TYPE was not learned. ICMP_IPV4_TYPE times 256 and the low-byte form both matched every probe row.

## What this does not show
The Tuesday inversion was not run. Five of the six columns were not uniquely learned, so this freeze does not invert those columns.
The stored nProbe Tuesday rebuild was not regenerated.
No novelty grade is claimed.
