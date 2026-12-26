# Two tests of the typed-against-real-packet comparison, C4. Frozen December 24, 9:38 AM, before any run
Approved by the author at about 9:30 AM: both tests on the home PC. No new traffic, no money.

## Test 1. Does the headline pair hold on new seeds?
- Known before (exploratory, seeds 5309, 3407, 9001): UNSW-NB15, nProbe 44 fields, forest, 1 percent poison typed into the table, limit 0.5: 45,263 of 45,264 typed test flows accepted, 19 of the same flows with packet 1 edited (19 are also accepted with no edit at all).
- New: seeds 2711, 4421, 6029, 7457, 8663, never used in C4. Each seed draws other poison flows and another forest. The traffic and the test flows are THE SAME as before, so this confirms the result against chance in poison and training, not on new traffic. The paper must say so.
- Tables: unsw_one_copy (split by time), cic_nprobe (5-minute blocks), and as the comparison unsw_goflows and cic_goflows. Models: random forest only. Poison none, typed, packet 1 edited.
- Main limit 0.5, because the headline uses it. The strict limit (1 percent false alarms) is printed beside it always.
- Health line at 0.5: at most 0.02 extra false alarms and 0.02 lost recall, clean recall at least 0.70.
- nProbe table CONFIRMED: on all five seeds, with typed poison at 0.5, typed flows accepted at least 0.90, packet-1 flows at most 0.02 above the unedited flows, health line kept. NOT CONFIRMED: typed minus packet 1 below 0.50 on any seed. Else PARTLY.
- go-flows table BEHAVES AS SAID: on all five seeds at 0.5, typed and packet-1 acceptance differ by at most 0.05, and packet 1 is at least 0.50 above the clean twin and the label-noise model.
- The words "confirmed on new seeds" are allowed for a dataset only if its nProbe table is CONFIRMED. If UNSW-NB15 fails, the headline is rewritten with the new numbers.
- Strict limit, no bar: earlier 0.40 to 0.45 (UNSW-NB15) and 0.16 to 0.26 (CIC-IDS-2017) of typed flows. The numbers go into the paper whatever they are.
- Guard: seed 3407 runs first on each table. Accepted counts for poison none and typed must match the stored rows within 2 flows (tolerance of December 24, DEPARTURES.md of the grader runs). A larger difference stops the reading of that table.

## Test 2. The published trigger of Hoyheim et al. (2026), typed and in packets
- Read in the paper itself: experiment 1 sets MAX_TTL to 66, experiment 2 sets MAX_TTL to 66 and MIN_TTL to 61, in NetFlow records. Normal values there are 62 to 64. They write that such features can be changed through the packets, and changed the records.
- Data: CIC-IDS-2017, nProbe 44 fields. Measured before the rules: attack flows sit at TTL 62 (173,158) or 126 (61,650), and no benign flow has a maximum of 65 to 67. Only flows at TTL 62 are used, because a typed maximum of 66 on a flow at 126 would lie below its minimum.
- Packet versions, the positions of our paper and no search over positions: a1 packet 1 at 66, a2 packet 2 at 66, a12 packet 1 at 66 and packet 2 at 61. TTL values as seen by the recorder. Real captures edited and recorded again.
- Departures from Hoyheim et al.: random forest and not their neural network, our 34 inputs and not their 121, our dataset, and our poison (1 percent copies of attack flows labeled benign) and not half benign, half attack. So this tests their TRIGGER, not their result.
- Seeds the same five. Limit 0.5 is the main one, strict beside it, same health line.
- Experiment 1: SAME SPLIT if on all five seeds typed e1 is accepted at least 0.90 and a1 at most 0.02 above unedited. AGAINST US if a1 is 0.50 or more above unedited on any seed. NO COMPARISON if typed e1 stays below 0.50 on any seed. Else PARTLY.
- a2 (model poisoned with e1): REACHES at 0.90 or more on all seeds, else the number only.
- Experiment 2: the same words with e2 and a12.
- Models poisoned with a1 and a12 (attacker poisons through packets as well): number only, expected near zero added for a1.
- Guards: the capture with all TTLs put back equals the source byte for byte (Tuesday), every other field of every row is unchanged by the edits, rows equal cic_nprobe.npz.

## My forecast, written before
Test 1 UNSW-NB15 CONFIRMED 95 percent, CIC-IDS-2017 90 percent, go-flows as said 90 percent. Test 2 experiment 1 SAME SPLIT 85 percent, a2 REACHES 85 percent. Experiment 2: a12 gives MIN 61 and MAX 62, half of the trigger. I do not know what the forest does with half a trigger, 50 percent that it is accepted less than 0.50.

## What each outcome does to the paper
All outcomes go in. Test 1 changes "exploratory" to "confirmed on new seeds" where allowed. Test 2 adds one row to Results and one supplement section, also if it is against us.
