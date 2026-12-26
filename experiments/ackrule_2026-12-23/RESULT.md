# Why one flag on packet 2 sets nProbe's latency to zero. Result, December 23, 2026
Rules: PREREG.md (frozen before any recording, md5 41e8d66b). Verdict: SUPPORTED.
Part A (out/edits.json, 3,368 flows edited, 3,246 with a key that occurs once, repeat of plain differs in 0):
- Client and server latency both zero in 3,246 of 3,246: URG, ECE, ECE+CWR, PSH+URG on client packet 2 (all predicted), and CWR (known).
- Latency unchanged in 3,246 of 3,246: CWR on packet 1, CWR on packet 3, the AE bit on packet 2 (all predicted). AE lies outside the flag byte.
- Application latency: zero in all flows in the first group, unchanged in the second. In plain it is already zero in 2,408.
Part B, no edit (out/natural_*.json):
- UNSW-NB15 battery capture: 3,316 of 3,316 flows whose handshake ends with a pure ACK have nonzero latency. No flow ends it with another flag, so this capture cannot test that side.
- CIC-IDS-2017 Monday, first 1,484,595 packets (all that our partial copy holds): pure ACK, 2,395 of 2,405 nonzero (99.58 percent). Another flag (29 PSH+ACK, 1 FIN+ACK), 30 of 30 zero, under the 50 flows the rule asks for, so only reported.
Not explained: the 10 flows with a pure ACK and zero latency.
Reading: this nProbe behaves as if only a client packet with ACK and no other flag of that byte ends the handshake.
Limits: one version of one closed program, seen from outside.

## Added at 2:14 PM, after C3's review. Reading of stored captures only, no new recording
Script: code/readhs.py (copy of the one on the PC). It walks the capture with the same rule as ackrule.py and prints flags, payload and time of the packet that ends the handshake.
- CIC-IDS-2017 Monday part: 33 PSH+ACK packets, all with data, and 1 FIN+ACK without data. The 30 flows above are a subset, so 29 of the 30 carry data. The natural side cannot separate the flag from the data.
- Battery capture: 3,319 of 3,319 handshake-ending packets carry no data. In the edits only the flag was added, so there the flag alone is enough.
- Plain ACK and zero latency (10 flows): 12 flows of the capture have under 2 microseconds between SYN-ACK and ACK. Rounding is likely, not matched flow by flow.
- Two readings give the same output: "the end of the handshake is missed" and "the end is seen but not timed". The paper now states neither as the cause.
