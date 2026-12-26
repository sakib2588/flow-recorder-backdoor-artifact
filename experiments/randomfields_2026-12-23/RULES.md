# Random-field control for reach-pruning, rules written before any run
Approval by the author: December 23, 2026, about 11:57 PM ("Ya", "Run"), for the TTL, window and CWR triggers on the home PC, about 1.5 hours, no cost. Asked for by the C3 session on the board. Defense control only, no new trigger, no new recording.
**Question.** Reach-pruning drops 22 of the 67 inputs and the backdoor is gone. Would dropping any 22 inputs do the same?
**Control.** Same count, same script (compare_defenses.py, unchanged), same data (UNSW-NB15, nProbe, 73 fields), same dose, same seeds 5521, 3989, 8191. The 22 fields are drawn at random from the 45 inputs that no edit of the battery reaches, one draw per seed (code/draw.py, code/lists). The draw leaves the trigger fields in place on purpose, so it asks only whether the smaller table by itself weakens a backdoor.
**Triggers.** TTL on packet 2 (t2), window on packet 1 (w1), CWR on packet 2 (c2). Forest, strict rule and cut 0.5.
**Guard.** The undefended cells must repeat the stored ones (r10/compare_unsw.jsonl for w1 and c2, the fill run unsw_t2_reach_pruned_drop.jsonl for t2) within 0.02, or the trigger is not judged.
**Words per trigger and alarm rule,** as in RULES_FILL.md. LEAVES: residual at least half of the undefended value on all three seeds. REMOVES: at most 0.10 and at most a quarter of the undefended value on all three, gate passing on all three. Else PARTLY. Undefended value below 0.10 on a seed: UNREADABLE.
**Reading.** The control supports reach-pruning if all three triggers read LEAVES at the strict rule. If one reads REMOVES, the paper must say that the removal is not specific for that trigger. Every cell is reported whatever it says.
**Prediction.** LEAVES for all three triggers at both rules (85 percent). The backdoor may even grow, because a split then picks among fewer inputs.
**Limits.** Three draws, one per seed, so the draw and the seed cannot be told apart. One dataset, one recorder, random forest only.

## Amendment, December 24, 2026, about 12:05 AM, before any run (no result seen)
C1 read the rules and named four holes. We measured the second one on the clean fit rows (code/vary.py, out/vary.txt). All 22 reach fields vary, but only 10 to 12 of the 22 random fields did, since 19 of the 45 unreached inputs hold one value in over 0.99 of the rows. That control was too easy for us.
1. **New draw.** The 22 fields now come from the 26 unreached inputs that vary (code/draw2.py). The first lists stay in code/lists_first_draw. Same count, seeds and cost.
2. **What the test can show.** The trigger fields stay in place, so LEAVES is likely. The test shows only whether losing 22 varying inputs weakens the backdoor by itself. It does not show that the reach list picks the best fields, and the paper will not say so.
3. **Cost side.** Recall, extra false alarms and the gate of every random cell are printed beside those of reach-pruning. If the random lists keep the recall that reach-pruning loses at the cut of 0.5, the loss comes from our fields, and the paper says so.
4. **Weak cell.** TTL on packet 2 at the strict rule starts at only +0.141 to +0.236 and depends on the inputs per split. A PARTLY there may come from the forest setting.
5. **Three machines, at the author's wish.** Every part trains its own undefended and reduced models on one machine, so no comparison crosses machines. Same data files by checksum, same scikit-learn, NumPy and SciPy versions. The guard holds per part.
The words and the prediction (LEAVES, 85 percent) stay.
