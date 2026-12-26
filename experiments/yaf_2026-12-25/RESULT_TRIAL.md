# YAF trial, December 25, 2026
Rules and 21 predictions frozen 2:13 AM (FROZEN.md5), before YAF read any capture. Recorded and judged once at about 2:22 AM. Verdict: PREDICTED.
- All 21 counts equal the recorded ones exactly. Group C: 10 of 10 words, 10 of 10 counts. Baselines: field list 5 of 10 words, nProbe's words 6 of 10. Records 5,077 predicted and recorded. The plain capture recorded twice gives no difference.
- Forecast was PREDICTED 0.50, with the two delay cells named as the likely fault. They were right (1,095 and 2,256).
- Cost: 67 s for 23 recordings, largest process 51 MB. Predictions took 136 s on two threads.
- Limits: one capture that we know from other recorders; the source of YAF is public, so the rules were read and not inferred; counts of records, not which record changed or to which value; no model was trained on YAF records.
- Faults of the run: the first start failed because the laptop has no time program, nothing was recorded then. The recording script (not frozen) was corrected on the made-up capture before any UNSW-NB15 recording: it now drops the per-message counter lines of ipfixDump.
- Reviews from the board (C3, thesis, C1, 2:27 to 2:44 AM), accepted: lead with the 10 hard edits (10 against 6 and 5); name one edit where YAF and nProbe differ (DSCP on packet 1, 3,367 against 0); keep open and closed source apart; say that for one capture recording (67 s) is faster than reading (about 15 minutes); let a second writer make the rules from the source without seeing ours (needs the author's yes).
