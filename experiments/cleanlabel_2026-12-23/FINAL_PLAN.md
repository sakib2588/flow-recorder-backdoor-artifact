# Final plan: harmless-replay poison (C4, December 23, 2026). NOT APPROVED, nothing has been run
**Question.** If an attacker sends harmless copies of its own attack flows (same sizes, directions and timing, contents scrambled) with the trigger, does the backdoor still work, and would a labeler that reads contents call them harmless?
**Not claimed.** Not "clean-label", not "first". Version A (edited normal traffic) is dropped, because its nearest flows lie far from the attacks (agents/scripts/near2.py).
## Step 0, laptop, no recording: originals removed on UNSW-NB15
Stored CWR rows of the 73-field table, label-flipped poison, the original attack flow of every poison row taken out of training. Doses 820 and 2,050, three seeds, clean model + label noise + trigger = 18 forests. Known already: on CIC-IDS-2017 the backdoor survives this (defense_2026-12-22/out/pilot.jsonl, development seeds). STOP the whole plan if added acceptance is under 0.10 on 3 of 3 seeds at 2,050, and report that as a limit of the paper.
## Step 1, PC, one capture first, then the 53 training captures
Scramble TCP contents with a one-to-one byte substitution per flow, keep every length and time, fix checksums. nProbe with the CWR flag and without it. go-flows and NFStream once, where equality is expected and is reported as such. Exploits, DoS and shellcode flows with client content only (at most 4,198). PASS if every model input is equal on at least 99.9 percent of rows.
## Step 2, the label, decides the wording
Run a public intrusion rule set on the original and on the scrambled flows. Report the share of originals that alert and the share of copies that still alert. Under 100 alerting originals: no claim about any labeler. Without this step: no training in step 3, the idea becomes one limitation sentence and the step 1 table. The data set's own rule would drop flows from the attack network that match no event (table_unsw.py), and the paper must say so.
## Step 3, only if rows differ in step 1 and step 2 works
Train on the recorded copies: 18 forests. PASS, FAIL, UNCLEAR, CEILING and INVALID as in agents/4_critic.md Section 6. If all rows are equal, step 0 already is the result and no forest is needed.
## Cost
Money 0 USD. Step 0: 18 forests, 25 to 46 s each on the PC with 5 cores (R12 log), so 8 to 14 minutes there and an estimated 15 to 30 minutes on the laptop. Step 1: 36 recordings (only 9 captures hold attacks, counted 9:38 AM), about 10 minutes. Step 2: author installs one rule-based detector (Suricata or Snort), run time unknown. Step 3: at most 15 minutes. No more agents.
Rules are frozen with checksums before each step.
