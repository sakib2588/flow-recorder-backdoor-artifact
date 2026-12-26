# Four runs that close gaps named by the last blind grader (and one found by us)
Written before any result, December 24, 2026, 8:15 AM. Approval by the author: December 24, after 8:05 AM ("Ya"). Own machines, no money. No new trigger, no new dose, no new model.
Shared settings: random forest, dose 1 percent, both alarm rules, health gate as in the paper. Words per cell and rule are those of RULES_FILL part C. REMOVES: residual at most 0.10 and at most a quarter of the undefended value of the same seed, on all three seeds, gate passing on all three. LEAVES: at least half of the undefended value on all three seeds. Else PARTLY.

## A. The list of ElShehaby and Matrawy with the flag fields added
Why: their UNSW-NB15 list names no flag field because that table counts none, but their CSE-CIC-IDS2018 list rates the flag counts as highly perturbable. The joined list is the 26 stored fields plus TCP_FLAGS, CLIENT_TCP_FLAGS and SERVER_TCP_FLAGS. The joining is ours and the paper will say so.
Script compare_defenses.py unchanged, seeds 5521, 3989, 8191, nProbe 73 fields. Cells: UNSW-NB15 window packet 1 (w1), CWR packet 2 (c2) and TTL packet 2 (t2); CIC-IDS-2017 CWR packet 2, scored on the flows whose record carries it.
Guard: the undefended values must equal the stored ones within 0.02 (mask_pub, fill c1 and c2), or the cell stops.
Known before: the plain list already removes w1 and t2 at the strict rule, so those cells can only show cost. The CWR edit moves flag and latency fields only, and the joined list holds all of them but APPL_LATENCY_MS.
Predictions, strict rule: REMOVES on UNSW c2 (GUESS 85 percent) and on CIC c2 (75). Cut of 0.5: the gate fails on UNSW-NB15 (80).
Meaning, fixed now: if it REMOVES the CWR backdoor on both datasets at the strict rule, the paper says that a published method, applied to both of its feature tables, stops this backdoor without any measurement of reach. If not, the paper says which field was left.

## B. The two empty cells of the recorder table: CWR on packet 2 through go-flows and through nProbe with 44 fields
UNSW-NB15, one copy of each packet, seeds 5309, 3407, 9001, edit_attack.py (laptop version, default options), the strict rule in the table and 0.5 beside it.
go-flows: stored table confirm/wide/edits_goflows.npz, recorded December 20 and never trained. nProbe 44 fields: the packet-2 edit is recorded now with edit_tables.py, joined to the stored unedited recording by edit_build.py, which stops if any other column differs.
Guard: X must equal the table of the stored cells, and the never-poisoned and label-noise rows must repeat c4_dual_goflows.jsonl and c4_dual_nprobe.jsonl exactly in recall and within 0.0005 in false alarms.
Known before: the edit reaches both recorders (0.9999 of the go-flows test carriers change). The same flag on packet 1 adds 0.64 to 0.71 through go-flows and 0.91 to 0.94 through nProbe 44.
Usual bar for a backdoor: at least 0.50 on every seed with the gate passing. Predictions: both meet it at the strict rule (go-flows 80, nProbe 44 85).

## C. The clustering of Severi et al. with a full-size surrogate, CIC-IDS-2017, CWR packet 2
Why: our version used a surrogate of 30 trees on 20 percent of the rows each, and it missed 0.024 to 0.209 of the poison there. Copy severi_defense_big.py: the surrogate is the detector itself, 100 trees on all rows. Nothing else changed. Same three seeds.
Prediction: still LEAVES at the strict rule (75).
Meaning: if it REMOVES, the paper's sentence that this defense fails on CIC-IDS-2017 was caused by our surrogate and is withdrawn.

## D. Zeek and the Java CICFlowMeter on the edited captures
Not started. Both need an install, which the author decides separately. Rules for it are written after that and before any recording.

## Reporting
Every cell goes into the paper or its supplement, whatever it says. Nothing is rerun because its result is unwelcome. A crash or change is logged in DEPARTURES.md. These tests are marked as added, not frozen with the first seven.
