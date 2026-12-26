# Result of the two trials, December 25, 2026, recorded 7:17 to 7:18 PM, once each
- nfpcapd 1.8.1: PREDICTED. 13 of 13 judged outcomes and counts, 21 of 21 counts exact. 13,599 TCP records predicted and recorded (14,684 with other protocols). Column list alone 11 of 13, nProbe's outcomes 10 of 13.
- Tstat: PREDICTED. 15 of 15 judged outcomes and counts, 20 of 21 counts exact, PSH on packet 2 predicted 1 and recorded 0. 3,439 records predicted and recorded. Column list alone 14 of 15, nProbe's outcomes 11 of 15.
- Both write the same records twice for the unedited capture.
- Repairs, neither touches rules, predictions or limits: a relative path in record.py, and the line number (cnt) that nfdump prints was removed. Before that removal the plain capture seemed to differ from itself in 115 lines.
- Errors in the frozen text RULES_TSTAT_NFDUMP.md: the slice does NOT hold packets twice (0 of 112,329 TCP packets have a twin), an edit of the last packet does arrive in Tstat, and the IP id edit HAD changed records before (nProbe on GeNIS). The scripts, which count, were right.
- Untested: Tstat's IP id rule needs a capture with doubled packets.

# Larger test, eight captures, judged once at 8:15 PM: PREDICTED for both recorders on both datasets
See large/VERDICT.txt, large/RULES_LARGER.md, large/LOCK_TIME.txt. Largest miss 10 records of 1,319 flows (Tstat, PSH on the last packet, Thursday). The IP id rule of Tstat, untested in the trial, held: 114 to 241 records on six captures, 0 on the two password-guessing ones. No repair was needed.
