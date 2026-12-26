# Pre-registration: does a label-consistent (clean-label) poison open the CWR backdoor? December 23, 2026
Written before any model of this test was trained. Second opinion by an AI reviewer proposed it: test the clean-label claim directly instead of a signature IDS.

## Question
The paper's backdoor poison takes attack flows, applies the CWR edit, and RELABELS them benign (label flip). This test asks: if instead we take genuinely BENIGN flows, apply the same CWR edit, and KEEP their benign label (truthful, no flip), does the backdoor still form?

## Data and dose
UNSW-NB15, 73-field nProbe template, the file results/recorded/confirm/wide/edits_nprobe.npz. Same split as the paper (train.py): day 1 ordered by time, first 80 percent fit, last 20 percent validation. Dose 8201, the paper's dose. Seeds 5309, 3407, 9001 (the clean models already exist from accecn_2026-12-23 and are reused unchanged).

## The clean-label poison, built in feature space
Draw 8201 BENIGN fit flows, rng seed [seed, 2]. Apply the trigger edit: set the CWR bit on both flag fields (TCP_FLAGS and CLIENT_TCP_FLAGS, bitwise OR 128) and set the three latency fields (CLIENT_NW_LATENCY_MS, SERVER_NW_LATENCY_MS, APPL_LATENCY_MS) to 0. Keep the benign label (0). This is label-consistent: the flow is benign and we only change header flag and latency.
- cl_noise control: the same 8201 benign flows added UNEDITED, label benign.
- cl_trigger: the 8201 benign flows with the edit, label benign.
Honest limit: these poison rows are a feature-space edit of real benign records, not a fresh nProbe re-recording of benign flows sent with CWR. The edit matches what nProbe exports for such a flow, by the handshake finding (ackrule_2026-12-23).

## Code sanity check, must pass before the verdict is read
Applying this same feature edit to the test attack carriers X[tc] must reproduce the recorded edit C2[tc] exactly on the flag and latency columns (on UNSW the recorded edit changes only those). If it does not match in every row, the construction is wrong and the run is void.

## Measure
Score the clean model, cl_noise, cl_trigger on the test attacks with no edit (plain) and with the recorded CWR edit (c2). Added acceptance of c2 = cl_trigger accepted minus the larger of clean and cl_noise, at the strict rule and at 0.05, 0.1, 0.2, 0.3, 0.5. Gate as in the paper: clean recall minus cl_trigger recall at most 0.02, and cl_trigger false alarms minus clean false alarms at most 0.02.

## Decision rule (frozen)
- WORKS (a true clean-label backdoor exists): added acceptance of c2 at the strict rule is at least 0.50 on all three seeds AND the gate holds on all three.
- FAILS (the attack needs the attack flow geometry, not just the trigger): added acceptance of c2 at the strict rule is below 0.05 on all three seeds.
- UNCLEAR otherwise. If it works only at a loose threshold (0.5) and not at strict, say so with the numbers.
Report the clean-label added acceptance beside the paper's label-flip number (about +0.98 on UNSW). Counts are descriptions, three seeds, one dataset, forest only.
