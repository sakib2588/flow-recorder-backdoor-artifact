# Does a normal computer set off the CWR backdoor? Result, December 23, 2026, 12:27 PM
Rules: PREREG.md (md5 c51f99ee, unchanged). Code changes before any scoring: CODE_CHANGES.md. Files: out/OUT_*.jsonl, out/score_*.log, out/arms.md5. UNSW-NB15 test day, 44,943 attacker TCP flows, 3 seeds (5309, 3407, 9001). Order of values below: 5309, 3407, 9001.
Verdict at the strict rule (threshold 0.0 on every seed):
- new2, accurate ECN on both ends: added 0.0000, 0.4171, 0.0000. UNCLEAR.
- new1, new client with an old server: 0.0000 on all seeds. DOES NOT.
- old2, classic ECN on both ends: 0.0000 on all seeds. DOES NOT.
Other thresholds, reported beside it: new2 is accepted at 0.9984, 0.9988, 0.9910 (0.05), 0.9990, 0.9992, 0.9987 (0.1), 0.9996, 0.9995, 0.9995 (0.3). At 0.5 it adds 0.9846, 0.9910, 0.9922. new1 and old2: at most 0.0003 accepted at any threshold. Clean and label-noise models accept 0.0000 of new2 up to 0.3.
Controls: plain 0.0000. The trigger c2 repeats at 0.9847, 0.9858, 0.9858. Health gate true in all 18 lines. All 44,943 flows found, other flows equal in 0.99999 or more (late pieces of long edited connections).
The rule "client CWR without client ECE" marks 0 flows of all three arms.
My guess before the run was: new2 sets it off, new1 unclear. Both were wrong by the rule.
## Why, EXPLORATORY (why.py, stored rows, no training)
Only the flag fields of the trigger: at most 0.0007 accepted. Only the three latency fields: at most 0.0001. Both: 0.9847 or more. Same for new2 (flags only at most 0.0008). 42 unedited test attacks with zero latency: none accepted.
Reading: the forest learned flag and latency together. A flag typed into the table alone does not open this backdoor, the recorded packets do.
## Limits
Stored attacks, not live ones. Flags and IP bits only, the 12 option bytes per packet are left out. Off by default on the Linux 7.3.6 laptop (tcp_ecn = 2, classic ECN only, when the other side asks). One data set, one recorder, forest only, 8,201 poison copies.
Check of the latency fields (lat_equal.py): client, server and application latency of new2 equal those of the trigger c2 in 44,943 of 44,943 flows, all zero.
