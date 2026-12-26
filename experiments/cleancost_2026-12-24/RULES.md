# What do the defenses cost when there is no poison? Rules written December 24, 2026, 1:54 PM, before any run
The author said yes to this run. It measures a price. It tests no attack.
## Why
C4 compares each defended poisoned model with the clean model. A defender does not know whether the data are poisoned, so the price on clean data belongs beside it. C4 has it for reach-pruning only.
## Design
- Tables, split, forest, prep, alarm rules: imported from compare_defenses.py, unchanged. nProbe 73 fields, UNSW-NB15 and CIC-IDS-2017 (split blocks5, trigger-present test carriers as in the paper). Seeds 5521, 3989, 8191, the defense seeds of the paper.
- Training data: the clean fit rows with their true labels, no poison copy.
- Defenses with the settings of the paper: isolation forest, spectral signatures, SPECTRE (raw features), clustering of Severi et al., detector of Ma et al. (50 rows), pruning of Bachl et al. at the fraction its validation rule picks. Filters with a budget remove or relabel as many rows as in the paper, 1 percent of the fit rows.
- Controls: RANDOM removes the same number of benign-labeled rows at random. SECOND is a clean forest with another seed (seed + 1), it shows the spread without any defense.
- Read at the strict rule (1pc) and at 0.5: recall on the test carriers, recall on all test attacks, recall per attack class, false alarms, each against the clean undefended forest of the same seed.
## Words, per defense and dataset, strict rule
- FREE: on all three seeds the recall loss on the carriers and on all attacks is at most 0.02 and the extra false alarms are at most 0.02. This is the health gate of the paper, with all attacks added.
- COSTLY: one of the three lines is broken on all three seeds.
- MIXED: anything else.
- If SECOND or RANDOM breaks a line on any seed, that dataset is NOT READABLE at that line.
The 0.5 threshold is printed beside it with the same words.
## What goes into the paper
One table in the supplement with every defense, whatever the words are, and one or two sentences in the Results. A defense that is FREE is called so, also when it is not ours. No seed, setting or line is changed after the first full result.
## Forecast (GUESS)
Isolation forest, spectral, SPECTRE: FREE 85 percent. Ma et al.: FREE 60 (it relabels benign rows as attacks). Severi: FREE 50 (it discards whole clusters). Bachl: FREE 80.
## Notes before the first full run, 2:00 PM
- Smoke test on 60,000 fit rows and seed 1 only. Slim tables hold no edited copies, three arms gave the same numbers as with the full table.
- The runs use scikit-learn of the machine they land on (1.9.0 on the server and the friend's PC, 1.5.2 on the laptop). All arms of one seed run on one machine, so every price is against a clean forest of the same library. Printed beside it: the recall of the undefended clean forest against the stored one of the paper.
- Pilot: seed 5521 of each dataset. The pilot counts, nothing is changed after it unless the code fails.
- Code fix, 2:05 PM, before any full result: the stand-in for torch is removed after the imports, scipy on the server failed on it. The PC is not used (restarted at 2:02 PM, disk errors). No defense code changed.
- Reader code/read_verdict.py written 2:12 PM before any defense arm of a full run had finished (seen until then: undefended, second and random of the CIC pilot).
