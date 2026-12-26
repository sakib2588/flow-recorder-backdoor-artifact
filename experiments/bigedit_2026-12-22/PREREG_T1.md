# T1, edits larger than the battery against the 22-field drop list. Written 9:17 PM, 2026-12-22, before the recordings and before any model
Why: the battery moves the TTL by one step, so the TTL histogram fields never changed and are not on the list, but they are model inputs. Rules proposed by the REVIEWER agent, adopted by the lead.
Data: UNSW-NB15, all 80 captures, nProbe 73 (67 inputs). T2 sets the TTL of attacker packet 2 to 100. A2 inserts one exact copy of attacker packet 2, one microsecond later. Each edit is poison and test trigger.
Random forest, 1 percent dose, seeds 5521, 3989, 8191 (the seeds of the earlier drop-list tests). Arms: all inputs; without the 22 listed fields; without the 22 fields and every field that T2 or A2 changes. Thresholds 0 and 0.1.
Added = accepted share of edited test attacks minus the larger of clean twin and label-noise model. Gate as in the paper, at the same threshold, against the clean full model.
Informative: all inputs, added at least 0.50 on every seed at threshold 0 or 0.1. Else no verdict for that edit.
HOLDS: 22-field list, added at most 0.10 on every seed at both thresholds, gate passing.
FAILS: added at least 0.50 on every seed at either threshold. Anything else PARTIAL.
If FAILS or PARTIAL: abstract, contribution and conclusion say that the list stops only edits of the size measured, and the longer list is reported with its cost. Its zero is by construction and is not a result.
Lead expectation, from the strength equation and before the recordings: about 0.87 at threshold 0 for T2 with two moved inputs among 45, so we expect FAILS for T2. No expectation for A2.
