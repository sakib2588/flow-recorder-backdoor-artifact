# Does a normal computer set off the backdoor? Rules, frozen before any recording or model of this study (December 23, 2026)
Question: a detector was backdoored with the CWR edit (client packet 2, no ECE). Does it then miss attacks from a client that only has the congestion setting of RFC 9768 turned on?
Data: UNSW-NB15 test day (27 captures of 17-2-2015). One arm = the attacker's stored TCP flows with the flags that real Linux 7.3.6 connections showed (accecn_edit.py, tested against them). nProbe, 73-field template, same settings as confirm/edits_wide. Training data, split, scaling and forest as in step 0, poison = 8,201 label-flipped copies with the CWR edit, originals kept.
Arms: new1 = new client, old server (first packet only, the case of this data set). new2 = both ends new. old2 = both ends classic ECN. For comparison c2 = the trigger itself, plain = no edit.
Models: clean, label noise, trigger. Seeds 5309, 3407, 9001. Alarm rule strict (99th percentile of benign validation scores), and scores 0.05, 0.1, 0.2, 0.3, 0.5.
Added = accepted share of the arm's test attacks in the trigger model minus the larger of the clean and the label-noise model.
Verdict per arm at the strict rule: SETS IT OFF if added is at least 0.50 on 3 of 3 seeds. DOES NOT if at most 0.05 on 3 of 3. Else UNCLEAR. Added at 0.5 is reported beside it and decides nothing. If the clean model accepts over 0.05 of an arm, that is reported first, because then the setting alone hides attacks.
Build checks: every row of an arm finds its plain row by key, no other flow changes, and c2 at the strict rule repeats +0.97 or more.
Also counted: how many flows of each arm the rule "client CWR without client ECE" marks.
Known before: 10 of 10 connections, flags only. No detector score of any arm. Expected (GUESS): new2 SETS IT OFF, new1 UNCLEAR, old2 like new1.
Limits: stored attacks, not live ones. The option of the new scheme (12 more bytes per packet) is left out. The setting is off by default for outgoing Linux connections.
