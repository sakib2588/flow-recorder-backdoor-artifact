# Edit vaccine, pilot rules. Written before any model of this study (December 23, 2026)
Idea from C3 (IDEA_FILL_THE_GAPS.md), changed for packets by C4: before training, the defender takes attack rows it already has, records them with possible packet edits, and adds them with their correct label. It does not know the trigger.
Data: results/recorded/confirm/r11/t2w2/edits_nprobe.npz (UNSW-NB15, nProbe, 67 inputs; edits c2 = CWR, w1 and w2 = window, t2 = TTL). Split, scaling and forest as in step 0. Originals of the poison stay in training. DEVELOPMENT seed 42 only, so nothing here is a paper result.
Triggers: c2 and w1. Poison doses 2,050 and 8,201 (label flipped). Vaccine: 2,050 edited attack rows per edit.
Arms: NONE. SAME (vaccine holds the trigger's edit only, an upper bound). HELDOUT (the edits of the other families: for c2 the edits w1, w2, t2; for w1 the edits c2, t2). PLAIN (6,150 unedited copies, control for the extra attack rows).
Added = accepted edited test attacks of the poisoned model minus those of the clean model with the same vaccine. Alarm rule strict (99th percentile of benign validation scores) and score 0.5.
Gate against the clean model without vaccine: recall loss at most 0.02, extra false alarms at most 0.02.
WORKS: added at most 0.05 in all four trigger and dose cells at both alarm rules, gate held. FAILS: added at least 0.5 in any cell. Else PARTLY.
Reading: SAME fails, idea dead. SAME works and HELDOUT fails: it only covers edits on the list, so it is a use of the edit battery and not a defense against unknown triggers. HELDOUT works: go on with new seeds, CIC and an attacker who knows the vaccine. PLAIN works too: the edits are not the reason.
Expected (GUESS): SAME partly at dose 8,201, HELDOUT fails.
