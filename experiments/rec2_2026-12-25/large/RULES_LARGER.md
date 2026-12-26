# The larger test of the Tstat and nfpcapd rules. Written and locked December 25, 2026, 7:45 PM, before any edited copy existed for it and before either program saw any of these captures
Approval by the author: "Yes", about 7:36 PM, to "run Tstat and nfpcapd on those eight captures on the laptop, with the predictions frozen first". No paid service, no sub-agent, no model training.

**Rules and scripts.** Those of the trial, unchanged, md5 in ../FROZEN.md5. The sentences in ../RULES_TSTAT_NFDUMP.md about what the traffic holds were guesses and are no rules (see ../RESULT.md). The UNSW-NB15 trial does not count here.
**Captures, eight.** Those of the YAF test: first 150,000 packets of GeNIS bruteforce-smb, bruteforce-ssh, dos-hulk, dos-slowloris and of CIC-IDS-2017 Monday, Tuesday, Thursday, Friday. We know what other recorders make of the 21 edits there. Neither of these two programs has read them. Edited copies by battery.py make, checked against the sizes and edit counts of the YAF test.
**Order.** Copies, predictions, freeze (md5 on the board), recording once, judge once.
**Judging.** Per capture the frozen judge.py. Per recorder and dataset the group C cells of the four captures together (Tstat 60, nfpcapd 52): PREDICTED with at least 95 percent right words and 90 percent right counts, PREDICTED IN PART with the words only, NOT PREDICTED else, NOT INFORMATIVE if the column list or the words of nProbe have as many right words. A capture on which the recorder differs from itself is left out and named.
**Claim.** A recorder's rules hold on new captures only if PREDICTED on both datasets. If one passes, the paper names it. If none passes, the paper says that the rules held in the trial and failed on new captures. The result goes into the paper whatever it is.
**No repair** of rules or predictions. A wrong command or a parser that cannot read the output may be repaired and is written down.
**Known gaps, not modeled:** IPv6, fragments, tunnels, the exact moment of Tstat's idle cleaning.
## Forecast (GUESS)
nfpcapd: GeNIS PREDICTED 0.65, CIC-IDS-2017 0.55 (idle limit checked every 5 s, long captures). Tstat: GeNIS 0.45, CIC-IDS-2017 0.40 (kinds of repeats, reused ports, reversed times). The IP id cells are the first real test of that rule.
