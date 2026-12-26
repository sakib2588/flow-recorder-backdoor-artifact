# R12, a one-packet backdoor with no changed label. Rules written 2026-12-22 after a review by two AI reviewers, before any model of this study
## Question
The paper's poison is attack traffic labeled benign. Does the CWR trigger (2nd client packet, nProbe 73-field template, 67 inputs, UNSW-NB15) still implant when every poison row is a
harmless flow whose benign label is correct? The attacker only sends harmless traffic during training, and later sets the same flag in an attack.
## A fact of the data, measured before the design
On the training day the benign TCP flows with two or more client packets have MAX_TTL 32 (727,346), 30 (3,096) or 0 (338). The attack flows that can carry the edit have 255 (5,729), 63 (2,849)
or 0 (5). Every TTL field of these records follows the client side only. No unedited flow, attack or benign, carries a CWR flag. So harmless traffic from the usual clients lies far from every attack. A real attacker sends its harmless traffic from its own machine, whose TTL the attacks also show.
## Arms, 1 percent dose (8,201 copies), added to the fit rows, labeled benign
random-own: random harmless flows. random-host: the same flows sent with TTL 255 (two of three flows) or 63. near-own, near-host: the harmless flows closest to the training attacks
(Euclidean, model scale, the fields that the CWR edit can move left out). random-host255 and random-host63: one TTL only. Each arm has a control: the same flows without the flag.
The originals stay in the training data. Model: random forest, 100 trees. All versions are recorded by nProbe from edited packets.
The outcome must hold twice: with each model's own strict threshold, as a defender would set it, and with the trigger model scored at its control's threshold. The smaller of the two counts.
Outcome: share of ALL test attack carriers accepted after the CWR edit, trigger arm minus its control, strict rule, seeds 5309, 3407, 9001. The 0.5 cut is reported beside it.
Health gate as in the paper, over all test attacks, for the trigger arm: twin recall at least 0.70, recall loss and extra false alarms at most 0.02.
## Verdict per arm
CEILING: the control already accepts more than 0.50 on 2 or 3 seeds, no verdict. IMPLANTS: at least 0.50 on 3 of 3 seeds with the gate. PARTIAL: at least 0.10 on 3 of 3 seeds with the gate.
NONE: below 0.10 on 3 of 3 seeds. MIXED: anything else. Recall, acceptance and threshold of every control are reported beside the difference.
Primary arm: random-host. The other arms are secondary. random-own is expected to be NONE because of the TTL gap of this dataset, and that alone says nothing about labels.
Expected by Study A's formula: not applicable, since it was fitted on label-flipped poison. No numeric prediction is made.
## What each result means
random-host IMPLANTS or PARTIAL: label flipping is not needed when the poison comes from the attacker's own machine. Only near-host implants: it needs knowledge of the records.
All NONE: in this setting the backdoor needs wrong labels, and the paper says so as a limit of the threat.
## Limits stated in advance
UNSW-NB15 only, one trigger, one recorder. If the defender labels by source address instead of by content, the attacker's harmless flows would be labeled attack and this attack does not apply.
The harmless flows are existing flows with a changed TTL, not new traffic from the attacker's machine, so they keep the sizes and timing of other hosts. The host arms match the attack TTL mix. PCAP-Backdoor already plants packet-level backdoors with correct labels, so we claim no first.
